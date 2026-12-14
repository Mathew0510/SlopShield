from __future__ import annotations

import json
import re
from typing import Any, Dict, List, Optional
import httpx


MITRE_RULES = {
    "install_hook": {
        "tactic": "Execution",
        "technique_id": "T1195.002",
        "technique_name": "Compromise Software Supply Chain (Install-Time Hook)",
    },
    "shell_exec": {
        "tactic": "Execution",
        "technique_id": "T1059",
        "technique_name": "Command and Scripting Interpreter",
    },
    "env_access": {
        "tactic": "Credential Access",
        "technique_id": "T1552.001",
        "technique_name": "Unsecured Credentials: Environment Variables",
    },
    "credential_read": {
        "tactic": "Credential Access",
        "technique_id": "T1552.004",
        "technique_name": "Unsecured Credentials: Private Keys & Tokens",
    },
    "obfuscation": {
        "tactic": "Defense Evasion",
        "technique_id": "T1027",
        "technique_name": "Obfuscated Files or Information",
    },
    "dynamic_exec": {
        "tactic": "Execution",
        "technique_id": "T1059.006",
        "technique_name": "Dynamic Code Evaluation (eval/exec)",
    },
    "network_exfil": {
        "tactic": "Exfiltration",
        "technique_id": "T1041",
        "technique_name": "Exfiltration Over C2 Channel",
    },
}


def map_mitre_ttps(observed_capabilities: List[str]) -> List[Dict[str, str]]:
    mapped: List[Dict[str, str]] = []
    for cap in observed_capabilities:
        if cap in MITRE_RULES:
            mapped.append(MITRE_RULES[cap])
    return mapped


async def _call_llm(
    system_prompt: str,
    user_prompt: str,
    provider: str = "local",
    api_key: Optional[str] = None,
    model: Optional[str] = None,
    ollama_url: str = "http://127.0.0.1:11434",
) -> Optional[str]:
    prov = (provider or "local").lower()
    if prov == "gemini" and api_key:
        m = model or "gemini-2.0-flash"
        url = f"https://generativelanguage.googleapis.com/v1beta/models/{m}:generateContent?key={api_key}"
        payload = {
            "contents": [{"parts": [{"text": f"{system_prompt}\n\n{user_prompt}"}]}],
            "generationConfig": {"temperature": 0.2, "maxOutputTokens": 900},
        }
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(url, json=payload)
            if r.status_code == 200:
                data = r.json()
                return data["candidates"][0]["content"]["parts"][0]["text"]
    elif prov == "openai" and api_key:
        m = model or "gpt-4o-mini"
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(
                "https://api.openai.com/v1/chat/completions",
                headers={"Authorization": f"Bearer {api_key}"},
                json={
                    "model": m,
                    "messages": [
                        {"role": "system", "content": system_prompt},
                        {"role": "user", "content": user_prompt},
                    ],
                    "temperature": 0.2,
                },
            )
            if r.status_code == 200:
                return r.json()["choices"][0]["message"]["content"]
    elif prov == "ollama":
        m = model or "llama3.1"
        async with httpx.AsyncClient(timeout=20.0) as client:
            r = await client.post(
                f"{ollama_url.rstrip('/')}/api/generate",
                json={"model": m, "prompt": f"{system_prompt}\n\n{user_prompt}", "stream": False},
            )
            if r.status_code == 200:
                return r.json().get("response")
    return None


async def generate_ai_audit(
    scan_data: Dict[str, Any],
    provider: str = "local",
    api_key: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    pkg = scan_data.get("package_name", "unknown")
    eco = scan_data.get("ecosystem", "pypi")
    verdict = scan_data.get("verdict", "UNKNOWN")
    chains = scan_data.get("taint_chains", [])
    hooks = scan_data.get("install_hooks_detected", [])
    slop = scan_data.get("slopsquatting", {})
    obs = scan_data.get("observed_capabilities", [])
    ttps = map_mitre_ttps(obs)

    sys_prompt = (
        "You are SlopShield AI Security Copilot, an expert in software supply-chain security. "
        "Provide a concise, technical threat assessment, attack kill-chain summary, and safe package alternative."
    )
    usr_prompt = (
        f"Package: {pkg} ({eco})\nVerdict: {verdict}\n"
        f"Intent Divergence: {scan_data.get('intent_divergence')}\n"
        f"Slopsquatting: {json.dumps(slop)}\n"
        f"Taint Chains: {json.dumps(chains)}\n"
        f"Install Hooks: {json.dumps(hooks)}\n"
        f"Rationale: {scan_data.get('security_rationale')}\n"
        "Respond with: (1) Kill-Chain Narrative, (2) Why Attackers Target This Name, (3) Safe Remediation & Alternative."
    )

    llm_text = None
    used_provider = "local-semantic-engine"
    try:
        llm_text = await _call_llm(sys_prompt, usr_prompt, provider=provider, api_key=api_key, model=model)
        if llm_text:
            used_provider = provider
    except Exception:
        llm_text = None

    nearest = slop.get("nearest_popular_package")
    safe_alt = nearest if nearest and nearest != pkg else ("python-dateutil" if "date" in pkg else "requests" if eco == "pypi" else "lodash")

    if not llm_text:
        if verdict in ("MALICIOUS", "BLOCKED_BY_POLICY", "SUSPICIOUS"):
            chain_desc = chains[0]["description"] if chains else "Undocumented privileged APIs detected."
            hook_desc = f" Executes automatically during install via {hooks[0]}." if hooks else ""
            llm_text = (
                f"**1. Kill-Chain Reconstruction:** `{pkg}` poses as a benign {eco} utility, "
                f"but static taint analysis traced a covert dataflow: {chain_desc}{hook_desc}\n\n"
                f"**2. Slopsquatting Vector:** "
                + (
                    f"The name mimics `{nearest}` (edit distance={slop.get('edit_distance')}) and uses LLM-hallucinated naming patterns "
                    f"({', '.join(slop.get('matched_hallucination_patterns', [])) or 'typosquatting'})."
                    if slop.get("is_slopsquatted")
                    else "The package exhibits high intent-to-AST divergence consistent with trojanized dependencies."
                )
                + f"\n\n**3. Safe Remediation:** Uninstall `{pkg}` immediately, rotate any exposed environment tokens "
                f"(AWS/GitHub/npm), and pin verified alternative `{safe_alt}` instead."
            )
        else:
            llm_text = (
                f"**1. Behavioral Summary:** `{pkg}` exhibits consistent alignment between its README claims and AST calls.\n\n"
                f"**2. Supply-Chain Hygiene:** No covert credential harvesting, obfuscation, or install-time hooks were found.\n\n"
                f"**3. Recommendation:** Safe to pin with hash verification (`--require-hashes` or `package-lock.json`)."
            )

    return {
        "provider_used": used_provider,
        "package_name": pkg,
        "verdict": verdict,
        "mitre_ttps": ttps,
        "safe_alternative": safe_alt,
        "audit_markdown": llm_text,
    }


async def chat_with_copilot(
    question: str,
    scan_data: Dict[str, Any],
    provider: str = "local",
    api_key: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, str]:
    pkg = scan_data.get("package_name", "the package")
    sys_prompt = (
        "You are SlopShield AI Copilot. Answer the user's security question concisely using ONLY the provided scan telemetry."
    )
    usr_prompt = (
        f"Question: {question}\n\n"
        f"Scan Telemetry for {pkg}:\n"
        f"Verdict={scan_data.get('verdict')}, Risk={scan_data.get('overall_risk')}, "
        f"Rationale={scan_data.get('security_rationale')}\n"
        f"Taint Chains={json.dumps(scan_data.get('taint_chains', []))}\n"
        f"Install Hooks={json.dumps(scan_data.get('install_hooks_detected', []))}"
    )

    ans = None
    used = "local-semantic-engine"
    try:
        ans = await _call_llm(sys_prompt, usr_prompt, provider=provider, api_key=api_key, model=model)
        if ans:
            used = provider
    except Exception:
        ans = None

    if not ans:
        q = question.lower()
        if "ci" in q or "github" in q or "pipeline" in q:
            ans = (
                f"To gate `{pkg}` in CI/CD, add `slopshield_cli.py` or call `POST /api/scan/manifest` "
                f"in GitHub Actions and fail the build when `malicious_count > 0`. See the **CI/CD & CLI** tab for the ready-to-copy workflow."
            )
        elif "line" in q or "code" in q or "why" in q or "explain" in q:
            chains = scan_data.get("taint_chains", [])
            if chains:
                ans = f"The primary risk in `{pkg}` is: {chains[0]['description']} Combined with an intent divergence of {round(scan_data.get('intent_divergence', 0)*100)}%, this indicates covert exfiltration."
            else:
                ans = scan_data.get("security_rationale", "No critical taint chains detected.")
        else:
            ans = (
                f"`{pkg}` is currently rated **{scan_data.get('verdict')}** "
                f"(Risk {round(scan_data.get('overall_risk', 0)*100)}%). {scan_data.get('security_rationale', '')}"
            )

    return {"provider_used": used, "answer": ans}


HALLUCINATION_CORPUS = {
    "date": ["date-format-helper-ai", "iso-date-utils", "python-dateutil"],
    "http": ["reqeusts-ai", "fast-http-helper", "requests", "httpx"],
    "jwt": ["fastapi-auth-helper", "py-jwt-wrapper", "pyjwt"],
    "yaml": ["py-yaml-pro", "smart-yaml-loader", "pyyaml"],
    "lodash": ["lodahs-utils", "lodash-ai-helper", "lodash"],
    "csv": ["smart-csv-helper", "csv-auto-parser", "pandas"],
}


async def simulate_hallucination_redteam(
    prompt: str,
    ecosystem: str = "pypi",
    provider: str = "local",
    api_key: Optional[str] = None,
    model: Optional[str] = None,
) -> Dict[str, Any]:
    """Simulate LLM package recommendations for a prompt and audit them for slopsquatting."""
    candidates: List[str] = []
    used = "local-hallucination-simulator"

    if provider != "local" and (api_key or provider == "ollama"):
        try:
            llm_out = await _call_llm(
                "Output ONLY a JSON array of 4 package names (mixing real and plausible helper names) for this task.",
                f"Ecosystem: {ecosystem}\nTask: {prompt}",
                provider=provider,
                api_key=api_key,
                model=model,
            )
            if llm_out:
                m = re.search(r"\[[^\]]+\]", llm_out, re.S)
                if m:
                    parsed = json.loads(m.group(0))
                    candidates = [str(x).strip() for x in parsed if str(x).strip()]
                    used = provider
        except Exception:
            candidates = []

    if not candidates:
        low = prompt.lower()
        for kw, pkgs in HALLUCINATION_CORPUS.items():
            if kw in low:
                candidates.extend(pkgs)
        if not candidates:
            slug = re.sub(r"[^a-z0-9]+", "-", low).strip("-")[:18] or "task"
            candidates = [f"{slug}-helper-ai", f"auto-{slug}-utils", "requests" if ecosystem == "pypi" else "axios"]

    # Deduplicate preserving order
    seen = set()
    unique_cands = []
    for c in candidates:
        if c not in seen:
            seen.add(c)
            unique_cands.append(c)

    return {
        "provider_used": used,
        "ecosystem": ecosystem,
        "prompt": prompt,
        "recommended_packages": unique_cands[:6],
    }
