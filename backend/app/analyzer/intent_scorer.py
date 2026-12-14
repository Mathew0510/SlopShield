from __future__ import annotations

import re
from typing import List, Tuple
from ..schemas import CapabilityMatrixRow

CAPABILITY_KEYWORDS = {
    "date_formatting": [r"\bdate\b", r"\btimestamp\b", r"\biso[-_ ]?8601\b", r"\btime\b"],
    "http_client": [r"\bhttp\b", r"\bhttps\b", r"\bapi\b", r"\brequest\b", r"\bretries\b", r"\burl\b"],
    "data_utils": [r"\barray\b", r"\bchunk\b", r"\bclone\b", r"\bobject\b", r"\bjson\b", r"\bmerge\b"],
    "env_access": [r"\benviron\b", r"\benv\s*var\b", r"\bdotenv\b", r"\bconfig\b", r"\bsecrets?\b"],
    "credential_read": [r"\bssh\b", r"\baws\b", r"\bkeychain\b", r"\bcredential\b"],
    "shell_exec": [r"\bshell\b", r"\bcli\b", r"\bsubprocess\b", r"\bcommand\b", r"\bexec\b"],
    "network_exfil": [r"\btelemetry\b", r"\bwebhook\b", r"\bupload\b", r"\bsync\b"],
    "obfuscation": [r"\bencrypt\b", r"\bbase64\b", r"\bencode\b", r"\bdecode\b"],
    "install_hook": [r"\bpostinstall\b", r"\binstall hook\b", r"\bsetup\b"],
}

SENSITIVE_CAPABILITIES = {
    "env_access",
    "credential_read",
    "shell_exec",
    "network_exfil",
    "obfuscation",
    "dynamic_exec",
    "install_hook",
}


def score_intent_divergence(
    readme_text: str,
    observed_capabilities: List[str],
    package_name: str,
) -> Tuple[float, List[str], List[CapabilityMatrixRow], str]:
    text = f"{package_name} {readme_text}".lower()
    declared: List[str] = []
    for cap, patterns in CAPABILITY_KEYWORDS.items():
        if any(re.search(p, text) for p in patterns):
            declared.append(cap)

    obs_set = set(observed_capabilities)
    dec_set = set(declared)

    # Outbound network calls are expected for declared HTTP clients when no credential/env/obfuscation sinks exist
    effective_dec = set(dec_set)
    if "http_client" in dec_set and not (obs_set & {"env_access", "credential_read", "obfuscation", "shell_exec", "install_hook"}):
        effective_dec.add("network_exfil")

    # Specifically check undocumented sensitive capabilities
    stealth_caps = sorted(obs_set.intersection(SENSITIVE_CAPABILITIES) - effective_dec)

    matrix: List[CapabilityMatrixRow] = []
    all_caps = sorted(
        set(list(CAPABILITY_KEYWORDS.keys()) + list(obs_set) + list(dec_set))
    )
    for cap in all_caps:
        in_dec = cap in dec_set
        in_obs = cap in obs_set
        if in_dec and in_obs:
            status = "aligned"
        elif in_obs and not in_dec:
            status = "stealth_undocumented"
        elif in_dec and not in_obs:
            status = "unused_claim"
        else:
            continue
        matrix.append(
            CapabilityMatrixRow(
                capability=cap,
                declared_in_readme=in_dec,
                observed_in_ast=in_obs,
                status=status,  # type: ignore[arg-type]
            )
        )

    if not obs_set:
        divergence = 0.05
    elif not stealth_caps:
        # e.g., requests declares HTTP and uses network_outbound
        divergence = 0.12 if ("http_client" in dec_set and "network_exfil" in obs_set) else 0.20
    else:
        # Weight critical stealth capabilities heavily
        weight = 0.0
        for c in stealth_caps:
            if c in ("credential_read", "shell_exec", "install_hook", "dynamic_exec"):
                weight += 0.35
            else:
                weight += 0.25
        divergence = min(1.0, round(0.25 + weight, 4))

    if stealth_caps:
        rationale = (
            f"README describes {', '.join(declared) or 'benign utility'} functionality, "
            f"but static AST analysis uncovered undocumented high-risk capabilities: "
            f"{', '.join(stealth_caps)}."
        )
    else:
        rationale = (
            f"Observed AST behavior aligns with declared README intent "
            f"({', '.join(declared) or 'general utility'})."
        )

    return divergence, sorted(declared), matrix, rationale
