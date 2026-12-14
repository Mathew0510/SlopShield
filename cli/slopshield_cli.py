#!/usr/bin/env python3
"""SlopShield Pro Pre-Install CLI Interceptor for pip and npm."""

from __future__ import annotations

import os
import subprocess
import sys
import httpx

API_URL = os.environ.get("SLOPSHIELD_API_URL", "http://127.0.0.1:8000")


def main() -> int:
    if len(sys.argv) < 4:
        print("Usage: slopshield_cli.py <pip|npm> install <package_name>")
        return 1

    mgr = sys.argv[1].lower()
    action = sys.argv[2].lower()
    pkg = sys.argv[3]
    eco = "pypi" if mgr == "pip" else "npm"

    if action != "install":
        return subprocess.call(sys.argv[1:])

    print(f"[SlopShield Pro] Pre-install verification for {pkg} ({eco})...")
    try:
        resp = httpx.post(
            f"{API_URL}/api/scan/package",
            json={"package_name": pkg, "ecosystem": eco, "live_fetch": True},
            timeout=15.0,
        )
        resp.raise_for_status()
        data = resp.json()
    except Exception as exc:
        print(f"[SlopShield Pro] Warning: Backend unreachable ({exc}). Failing closed.")
        return 2

    verdict = data["verdict"]
    risk = data["overall_risk"]
    div = data["intent_divergence"]
    slop = data["slopsquatting"]["risk_score"]
    print(
        f"[SlopShield Pro] Verdict: {verdict} | Risk={risk:.2f} | "
        f"IntentDiv={div:.2f} | Slopsquat={slop:.2f}"
    )

    for chain in data.get("taint_chains", []):
        print(f"  -> Taint Chain: {chain['description']}")

    if verdict in ("MALICIOUS", "BLOCKED_BY_POLICY"):
        print(f"[SlopShield Pro] BLOCKED {pkg}: {data['security_rationale']}")
        return 1

    if verdict == "SUSPICIOUS":
        print(f"[SlopShield Pro] WARNING {pkg}: {data['security_rationale']}")
        ans = input("Proceed with installation anyway? [y/N]: ").strip().lower()
        if ans != "y":
            print("[SlopShield Pro] Installation aborted by user.")
            return 1

    print(f"[SlopShield Pro] Allowed. Executing: {mgr} install {pkg}")
    return subprocess.call([mgr, "install", pkg])


if __name__ == "__main__":
    raise SystemExit(main())
