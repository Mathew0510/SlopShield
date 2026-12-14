from __future__ import annotations

import base64
import json
import math
import re
from collections import Counter
from typing import Dict, List, Set, Tuple
from ..schemas import FileEntropyReport, TaintChain, TaintFinding

try:
    from tree_sitter import Language, Parser
    import tree_sitter_python as tspython
    import tree_sitter_javascript as tsjavascript

    PY_PARSER = Parser(Language(tspython.language()))
    JS_PARSER = Parser(Language(tsjavascript.language()))
except Exception:
    PY_PARSER = None
    JS_PARSER = None


SOURCE_PATTERNS: List[Tuple[str, str, str, str]] = [
    (r"os\.environ(?:\.get)?|os\.getenv", "env_access", "os.environ", "high"),
    (r"process\.env\b", "env_access", "process.env", "high"),
    (r"(?:\.ssh/id_rsa|\.aws/credentials|\.npmrc|\.pypirc|/etc/passwd)", "credential_read", "sensitive_file_path", "critical"),
    (r"fs\.readFileSync|open\([^)]*(?:ssh|aws|env|token|secret)", "credential_read", "sensitive_file_read", "critical"),
]

TRANSFORM_PATTERNS: List[Tuple[str, str, str, str]] = [
    (r"base64\.(?:b64encode|b64decode)|Buffer\.from\([^)]*['\"]base64['\"]|atob\(|btoa\(", "obfuscation", "base64_codec", "medium"),
    (r"zlib\.(?:compress|decompress)|marshal\.loads|pickle\.loads", "obfuscation", "binary_decode", "high"),
    (r"\b(?:eval|exec)\s*\(|new Function\s*\(", "dynamic_exec", "eval/exec", "critical"),
]

SINK_PATTERNS: List[Tuple[str, str, str, str]] = [
    (r"subprocess\.(?:Popen|run|call|check_output)|os\.(?:system|popen)|child_process|exec\s*\(", "shell_exec", "shell_exec", "critical"),
    (r"urllib\.request\.urlopen|requests\.(?:post|put|get)|httpx\.(?:post|get)|fetch\s*\(|axios\.(?:post|get)|socket\.connect", "network_exfil", "network_outbound", "high"),
]

STRING_LITERAL_RE = re.compile(r"(['\"])([A-Za-z0-9+/=_\-:.]{16,})\1")
B64_CANDIDATE_RE = re.compile(r"['\"]([A-Za-z0-9+/]{16,}={0,2})['\"]")


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(-sum((c / length) * math.log2(c / length) for c in counts.values()), 3)


def static_deobfuscate(code: str) -> List[str]:
    """Statically decode base64 string literals without executing code."""
    decoded_items: List[str] = []
    for m in B64_CANDIDATE_RE.finditer(code):
        raw = m.group(1)
        if len(raw) % 4 != 0:
            continue
        try:
            b = base64.b64decode(raw, validate=True)
            txt = b.decode("utf-8")
            if sum(1 for ch in txt if 32 <= ord(ch) <= 126) / max(1, len(txt)) >= 0.85:
                if any(k in txt.lower() for k in ("http", "curl", "fetch", "urllib", "eval", "exec", "sh", "env")):
                    decoded_items.append(f"{raw[:18]}... -> {txt[:120]}")
        except Exception:
            continue
    return decoded_items


def _walk_tree_sitter_calls(code: str, is_js: bool) -> Set[int]:
    parser = JS_PARSER if is_js else PY_PARSER
    if parser is None:
        return set()
    try:
        tree = parser.parse(code.encode("utf-8", errors="replace"))
        call_lines: Set[int] = set()
        stack = [tree.root_node]
        while stack:
            node = stack.pop()
            if node.type in ("call", "call_expression"):
                call_lines.add(node.start_point[0] + 1)
            stack.extend(node.children)
        return call_lines
    except Exception:
        return set()


def extract_ast_and_taint(files: Dict[str, str]) -> Tuple[
    List[TaintFinding],
    List[TaintChain],
    List[FileEntropyReport],
    List[str],
    List[str],
    List[str],
]:
    findings: List[TaintFinding] = []
    chains: List[TaintChain] = []
    entropy_reports: List[FileEntropyReport] = []
    install_hooks: List[str] = []
    observed_caps: Set[str] = set()
    decoded_payloads: List[str] = []
    fid = 1

    for fname, content in files.items():
        if fname.endswith("package.json"):
            try:
                pkg = json.loads(content)
                scripts = pkg.get("scripts", {})
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    if hook in scripts:
                        cmd = str(scripts[hook])
                        install_hooks.append(f"package.json scripts.{hook}: {cmd}")
                        observed_caps.add("install_hook")
                        findings.append(
                            TaintFinding(
                                id=f"f-{fid}",
                                file=fname,
                                line=1,
                                stage="install_hook",
                                category="install_hook",
                                symbol=f"scripts.{hook}",
                                severity="critical",
                                snippet=f'"{hook}": "{cmd}"',
                                entropy=shannon_entropy(cmd),
                            )
                        )
                        fid += 1
            except Exception:
                pass
            continue

        if not fname.endswith((".py", ".js", ".ts", ".mjs", ".cjs")):
            continue

        is_js = fname.endswith((".js", ".ts", ".mjs", ".cjs"))
        ts_call_lines = _walk_tree_sitter_calls(content, is_js=is_js)

        deobf = static_deobfuscate(content)
        if deobf:
            decoded_payloads.extend(f"[{fname}] {d}" for d in deobf)
            observed_caps.add("obfuscation")

        file_ent = shannon_entropy(content)
        max_lit_ent = 0.0
        for m in STRING_LITERAL_RE.finditer(content):
            e = shannon_entropy(m.group(2))
            if e > max_lit_ent:
                max_lit_ent = e

        obf_flag = max_lit_ent >= 4.4 or file_ent >= 5.1 or bool(deobf)
        if obf_flag:
            observed_caps.add("obfuscation")
        entropy_reports.append(
            FileEntropyReport(
                file=fname,
                shannon_entropy=file_ent,
                max_literal_entropy=max_lit_ent,
                obfuscation_flagged=obf_flag,
            )
        )

        if fname.endswith("setup.py") and ("cmdclass" in content or "Popen" in content or "urlopen" in content or "os.system" in content):
            install_hooks.append(f"{fname}: code executed during package setup")
            observed_caps.add("install_hook")

        file_sources: List[TaintFinding] = []
        file_transforms: List[TaintFinding] = []
        file_sinks: List[TaintFinding] = []

        lines = content.splitlines()
        for idx, raw_line in enumerate(lines, start=1):
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#") or stripped.startswith("//"):
                continue

            for pat, cat, sym, sev in SOURCE_PATTERNS:
                if re.search(pat, stripped):
                    observed_caps.add(cat)
                    tf = TaintFinding(
                        id=f"f-{fid}",
                        file=fname,
                        line=idx,
                        stage="source",
                        category=cat,
                        symbol=sym,
                        severity=sev,  # type: ignore[arg-type]
                        snippet=stripped[:180],
                        entropy=shannon_entropy(stripped),
                    )
                    findings.append(tf)
                    file_sources.append(tf)
                    fid += 1

            for pat, cat, sym, sev in TRANSFORM_PATTERNS:
                if re.search(pat, stripped):
                    observed_caps.add(cat)
                    tf = TaintFinding(
                        id=f"f-{fid}",
                        file=fname,
                        line=idx,
                        stage="transform",
                        category=cat,
                        symbol=sym,
                        severity=sev,  # type: ignore[arg-type]
                        snippet=stripped[:180],
                        entropy=shannon_entropy(stripped),
                    )
                    findings.append(tf)
                    file_transforms.append(tf)
                    fid += 1

            for pat, cat, sym, sev in SINK_PATTERNS:
                if re.search(pat, stripped):
                    confirmed_sev = "critical" if (cat == "shell_exec" or idx in ts_call_lines and file_sources) else sev
                    observed_caps.add(cat)
                    tf = TaintFinding(
                        id=f"f-{fid}",
                        file=fname,
                        line=idx,
                        stage="sink",
                        category=cat,
                        symbol=sym,
                        severity=confirmed_sev,  # type: ignore[arg-type]
                        snippet=stripped[:180],
                        entropy=shannon_entropy(stripped),
                    )
                    findings.append(tf)
                    file_sinks.append(tf)
                    fid += 1

        if file_sources and file_sinks:
            src = file_sources[0]
            snk = file_sinks[0]
            trn = file_transforms[0] if file_transforms else None
            chain_lines = [src.line] + ([trn.line] if trn else []) + [snk.line]
            chains.append(
                TaintChain(
                    chain_id=f"chain-{len(chains) + 1}",
                    file=fname,
                    source=src.symbol,
                    transform=trn.symbol if trn else None,
                    sink=snk.symbol,
                    severity="critical" if (trn or snk.severity == "critical") else "high",
                    description=(
                        f"Sensitive data from {src.symbol} (L{src.line})"
                        + (f" passes through {trn.symbol} (L{trn.line})" if trn else "")
                        + f" to {snk.symbol} (L{snk.line})."
                    ),
                    lines=chain_lines,
                )
            )

    return findings, chains, entropy_reports, install_hooks, sorted(observed_caps), decoded_payloads
