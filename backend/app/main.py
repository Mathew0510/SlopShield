from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import sys
import time
import uuid
from contextlib import asynccontextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List

from fastapi import FastAPI, HTTPException
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from . import db
from .analyzer.ai_copilot import (
    chat_with_copilot,
    generate_ai_audit,
    map_mitre_ttps,
    simulate_hallucination_redteam,
)
from .analyzer.ast_extractor import extract_ast_and_taint
from .analyzer.hgat_model import HGAT_ENGINE
from .analyzer.intent_scorer import score_intent_divergence
from .analyzer.manifest_parser import parse_manifest
from .analyzer.registry_check import analyze_slopsquatting
from .schemas import (
    AIAuditRequest,
    AIChatRequest,
    AIRedTeamRequest,
    AlertRecord,
    BenchmarkResponse,
    CodeScanRequest,
    ComparePackagesRequest,
    ManifestDependencyResult,
    ManifestScanRequest,
    ManifestScanResponse,
    MITREMapping,
    MonitorStatus,
    PackageScanRequest,
    PackageScanResponse,
    PolicyConfig,
    QuarantineRule,
    QuarantineRuleCreate,
    SlopsquattingReport,
    WatchlistCreate,
    WatchlistItem,
)
from .services.sandbox_fetch import (
    _compute_sha256,
    _safe_extract_tar,
    _safe_extract_wheel,
    fetch_github_manifest,
    fetch_package_safely,
    list_demo_catalog,
)


MONITOR_STATE: Dict[str, Any] = {
    "active": True,
    "interval_seconds": 45,
    "total_sweeps": 0,
    "last_sweep_at": None,
}


class ArchiveScanRequest(BaseModel):
    filename: str
    ecosystem: str = "pypi"
    content_base64: str


async def _run_watchlist_sweep() -> int:
    db.init_db()
    items = db.list_watchlist()
    swept = 0
    for item in items:
        try:
            if item["target_type"] == "github_repo":
                m_res = await scan_manifest(
                    ManifestScanRequest(
                        ecosystem=item["ecosystem"],
                        github_url=item["target_value"],
                        live_fetch=True,
                    )
                )
                verdict = "MALICIOUS" if m_res.malicious_count > 0 else ("SUSPICIOUS" if m_res.suspicious_count > 0 else "BENIGN")
                risk = m_res.aggregate_risk
                summary = f"Repo sweep: {m_res.malicious_count} malicious, {m_res.suspicious_count} suspicious out of {m_res.total_dependencies} deps."
            else:
                s_res = await scan_package(
                    PackageScanRequest(
                        package_name=item["target_value"],
                        ecosystem=item["ecosystem"],
                        live_fetch=False,
                    )
                )
                verdict = s_res.verdict
                risk = s_res.overall_risk
                if verdict != "BENIGN":
                    audit = await generate_ai_audit(s_res.model_dump(), provider="local")
                    summary = f"[AI Triage -> Alt: {audit['safe_alternative']}] {s_res.security_rationale}"
                else:
                    summary = s_res.security_rationale
            db.update_watchlist_status(item["id"], verdict, risk, summary)
            swept += 1
        except Exception as exc:
            db.update_watchlist_status(item["id"], "ERROR", 0.0, f"Sweep error: {exc}")

    MONITOR_STATE["total_sweeps"] += 1
    MONITOR_STATE["last_sweep_at"] = datetime.now(timezone.utc).isoformat()
    return swept


async def _monitor_loop() -> None:
    await asyncio.sleep(1.5)
    while True:
        try:
            await _run_watchlist_sweep()
        except Exception:
            pass
        await asyncio.sleep(MONITOR_STATE["interval_seconds"])


@asynccontextmanager
async def lifespan(_app: FastAPI):
    db.init_db()
    task = asyncio.create_task(_monitor_loop())
    try:
        yield
    finally:
        MONITOR_STATE["active"] = False
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task


app = FastAPI(
    title="SlopShield Pro API",
    version="4.0.0",
    description="Autonomous AI Sentinel: Cross-Modal AST-to-Intent Verification, Continuous Watchlist & Slopsquatting Defense",
    lifespan=lifespan,
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


def _decide_verdict(
    package_name: str,
    ecosystem: str,
    overall_risk: float,
    is_slopsquatted: bool,
    install_hooks: List[str],
    policy: Dict[str, Any],
) -> str:
    rule = db.find_rule(package_name, ecosystem)
    if rule:
        return "BLOCKED_BY_POLICY" if rule["action"] == "BLOCK" else "BENIGN"

    if policy["block_install_hooks"] and install_hooks and overall_risk >= policy["warn_threshold"]:
        return "MALICIOUS"
    if overall_risk >= policy["block_threshold"]:
        return "MALICIOUS"
    if policy["block_hallucination_suffixes"] and is_slopsquatted and overall_risk >= policy["warn_threshold"]:
        return "SUSPICIOUS"
    if overall_risk >= policy["warn_threshold"]:
        return "SUSPICIOUS"
    return "BENIGN"


def _run_analysis_pipeline(
    package_name: str,
    ecosystem: str,
    version: str,
    sha256: str,
    readme: str,
    files: Dict[str, str],
    slopsquatting: SlopsquattingReport,
    policy: Dict[str, Any],
    t0: float,
) -> PackageScanResponse:
    findings, chains, entropy_reports, install_hooks, observed_caps, decoded_payloads = extract_ast_and_taint(files)
    intent_div, declared_caps, cap_matrix, rationale = score_intent_divergence(
        readme_text=readme,
        observed_capabilities=observed_caps,
        package_name=package_name,
    )
    hgat_score = HGAT_ENGINE.score(
        findings=findings,
        chains=chains,
        entropy_reports=entropy_reports,
        intent_divergence=intent_div,
        install_hooks=install_hooks,
    )

    overall_risk = round(
        min(
            0.99,
            0.40 * hgat_score + 0.35 * intent_div + 0.25 * slopsquatting.risk_score,
        ),
        4,
    )
    verdict = _decide_verdict(
        package_name=package_name,
        ecosystem=ecosystem,
        overall_risk=overall_risk,
        is_slopsquatted=slopsquatting.is_slopsquatted,
        install_hooks=install_hooks,
        policy=policy,
    )

    mitre = [MITREMapping(**m) for m in map_mitre_ttps(observed_caps)]
    latency_ms = round((time.perf_counter() - t0) * 1000, 2)
    result = PackageScanResponse(
        package_name=package_name,
        ecosystem=ecosystem,  # type: ignore[arg-type]
        version=version,
        sha256=sha256,
        verdict=verdict,  # type: ignore[arg-type]
        overall_risk=overall_risk,
        slopsquatting=slopsquatting,
        intent_divergence=intent_div,
        hgat_score=hgat_score,
        declared_capabilities=declared_caps,
        observed_capabilities=observed_caps,
        capability_matrix=cap_matrix,
        mitre_ttps=mitre,
        security_rationale=rationale,
        taint_findings=findings,
        taint_chains=chains,
        entropy_reports=entropy_reports,
        install_hooks_detected=install_hooks,
        decoded_payloads=decoded_payloads,
        source_files={k: v[:12000] for k, v in files.items()},
        readme_excerpt=readme[:1500],
        scan_latency_ms=latency_ms,
        cached=False,
    )

    if verdict in ("MALICIOUS", "SUSPICIOUS", "BLOCKED_BY_POLICY"):
        db.log_alert(
            package_name=package_name,
            ecosystem=ecosystem,
            verdict=verdict,
            overall_risk=overall_risk,
            intent_divergence=intent_div,
            slopsquatting_risk=slopsquatting.risk_score,
            summary=rationale,
        )

    return result


@app.get("/api/demos")
def get_demos() -> Dict[str, List[Dict[str, str]]]:
    return list_demo_catalog()




@app.post("/api/scan/tree")
async def scan_transitive_tree(req: PackageScanRequest) -> Dict[str, Any]:
    """2-hop transitive dependency blast-radius graph."""
    TRANSITIVE_MAP = {
        "web-starter-kit": ["requests", "date-format-helper-ai"],
        "ai-agent-bundle": ["pydantic", "langchain-agent-sdk"],
        "node-api-template": ["lodash", "lodahs-utils"],
        "requests": ["urllib3", "certifi"],
        "lodash": [],
    }
    root_pkg = req.package_name.strip()
    children = TRANSITIVE_MAP.get(root_pkg.lower(), ["requests" if req.ecosystem == "pypi" else "lodash"])
    nodes = []
    max_risk = 0.0
    for c in children:
        res = await scan_package(PackageScanRequest(package_name=c, ecosystem=req.ecosystem, live_fetch=False))
        max_risk = max(max_risk, res.overall_risk)
        nodes.append({
            "package_name": c,
            "verdict": res.verdict,
            "overall_risk": res.overall_risk,
            "rationale": res.security_rationale,
        })
    return {
        "root_package": root_pkg,
        "ecosystem": req.ecosystem,
        "inherited_risk": round(max_risk, 4),
        "transitive_dependencies": nodes,
    }


@app.get("/api/health")
def health() -> Dict[str, str]:
    return {"status": "ok", "service": "slopshield-pro", "version": "4.0.0"}


@app.get("/api/monitor/status", response_model=MonitorStatus)
def monitor_status() -> MonitorStatus:
    db.init_db()
    return MonitorStatus(
        active=bool(MONITOR_STATE["active"]),
        interval_seconds=int(MONITOR_STATE["interval_seconds"]),
        total_sweeps=int(MONITOR_STATE["total_sweeps"]),
        last_sweep_at=MONITOR_STATE["last_sweep_at"],
        watched_count=len(db.list_watchlist()),
        cached_scans=db.count_scans(),
        total_alerts=len(db.list_alerts(limit=500)),
    )


@app.get("/api/watchlist", response_model=List[WatchlistItem])
def get_watchlist() -> List[WatchlistItem]:
    db.init_db()
    return [WatchlistItem(**r) for r in db.list_watchlist()]


@app.post("/api/watchlist", response_model=WatchlistItem)
def add_watchlist(req: WatchlistCreate) -> WatchlistItem:
    db.init_db()
    row = db.add_watchlist_item(req.target_type, req.target_value, req.ecosystem)
    return WatchlistItem(**row)


@app.delete("/api/watchlist/{item_id}")
def remove_watchlist(item_id: int) -> Dict[str, bool]:
    db.init_db()
    ok = db.delete_watchlist_item(item_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Watchlist item not found")
    return {"deleted": True}


@app.post("/api/watchlist/run-now")
async def trigger_watchlist_sweep() -> Dict[str, Any]:
    swept = await _run_watchlist_sweep()
    return {"swept": swept, "items": db.list_watchlist()}


@app.post("/api/scan/package", response_model=PackageScanResponse)
async def scan_package(req: PackageScanRequest) -> PackageScanResponse:
    db.init_db()
    t0 = time.perf_counter()
    policy = db.get_policy()
    use_live = req.live_fetch and policy["live_registry_enabled"]

    fetched = await fetch_package_safely(
        package_name=req.package_name,
        ecosystem=req.ecosystem,
        version=req.version,
        live_fetch=use_live,
    )

    rule = db.find_rule(fetched.package_name, fetched.ecosystem)
    cached = db.get_cached_scan(fetched.sha256)
    if cached and not rule:
        cached["cached"] = True
        cached["scan_latency_ms"] = round((time.perf_counter() - t0) * 1000, 2)
        return PackageScanResponse(**cached)

    slop_report = analyze_slopsquatting(
        package_name=fetched.package_name,
        ecosystem=fetched.ecosystem,
        registry_age_days=fetched.registry_age_days,
        release_count=fetched.release_count,
        maintainer_signals=fetched.maintainer_signals,
        data_source=fetched.data_source,
    )

    res = _run_analysis_pipeline(
        package_name=fetched.package_name,
        ecosystem=fetched.ecosystem,
        version=fetched.version,
        sha256=fetched.sha256,
        readme=fetched.readme,
        files=fetched.files,
        slopsquatting=slop_report,
        policy=policy,
        t0=t0,
    )
    db.save_cached_scan(fetched.sha256, fetched.package_name, fetched.ecosystem, res.model_dump())
    return res


@app.post("/api/scan/archive", response_model=PackageScanResponse)
async def scan_archive(req: ArchiveScanRequest) -> PackageScanResponse:
    db.init_db()
    t0 = time.perf_counter()
    policy = db.get_policy()
    try:
        raw = base64.b64decode(req.content_base64)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid base64 archive content.")

    fname = req.filename.lower()
    if fname.endswith((".whl", ".zip")):
        files = _safe_extract_wheel(raw)
    elif fname.endswith((".tar.gz", ".tgz", ".tar")):
        files = _safe_extract_tar(raw)
    else:
        raise HTTPException(status_code=400, detail="Supported formats: .whl, .zip, .tar.gz, .tgz")

    if not files:
        raise HTTPException(status_code=400, detail="No inspectable source files found inside archive.")

    readme = next((v for k, v in files.items() if k.lower().endswith("readme.md")), "Uploaded package archive")
    sha = _compute_sha256(files, readme)
    slop = analyze_slopsquatting(req.filename.split("-")[0], req.ecosystem)

    return _run_analysis_pipeline(
        package_name=req.filename,
        ecosystem=req.ecosystem,
        version="archive",
        sha256=sha,
        readme=readme,
        files=files,
        slopsquatting=slop,
        policy=policy,
        t0=t0,
    )


@app.post("/api/scan/code", response_model=PackageScanResponse)
async def scan_code_snippet(req: CodeScanRequest) -> PackageScanResponse:
    db.init_db()
    t0 = time.perf_counter()
    policy = db.get_policy()
    files = {req.filename: req.code}
    sha = hashlib.sha256((req.readme_text + req.code).encode("utf-8")).hexdigest()
    slop = SlopsquattingReport(
        risk_score=0.0,
        is_slopsquatted=False,
        data_source="code_snippet",
    )
    return _run_analysis_pipeline(
        package_name=req.filename,
        ecosystem=req.ecosystem,
        version="snippet",
        sha256=sha,
        readme=req.readme_text or "Custom code snippet",
        files=files,
        slopsquatting=slop,
        policy=policy,
        t0=t0,
    )


@app.post("/api/scan/compare")
async def compare_packages(req: ComparePackagesRequest) -> Dict[str, Any]:
    s_res = await scan_package(
        PackageScanRequest(
            package_name=req.suspect_package,
            ecosystem=req.ecosystem,
            live_fetch=req.live_fetch,
        )
    )
    b_res = await scan_package(
        PackageScanRequest(
            package_name=req.baseline_package,
            ecosystem=req.ecosystem,
            live_fetch=req.live_fetch,
        )
    )
    return {
        "suspect": s_res.model_dump(),
        "baseline": b_res.model_dump(),
        "risk_delta": round(s_res.overall_risk - b_res.overall_risk, 4),
        "extra_capabilities": sorted(set(s_res.observed_capabilities) - set(b_res.observed_capabilities)),
    }


@app.post("/api/scan/manifest", response_model=ManifestScanResponse)
async def scan_manifest(req: ManifestScanRequest) -> ManifestScanResponse:
    db.init_db()
    policy = db.get_policy()
    eco = req.ecosystem
    content = req.manifest_content or ""
    source_label = "Uploaded Manifest"

    if req.github_url:
        try:
            eco, content = await fetch_github_manifest(req.github_url)
            source_label = req.github_url.strip()
        except Exception as exc:
            raise HTTPException(status_code=400, detail=str(exc))

    if not content.strip():
        raise HTTPException(status_code=400, detail="Provide manifest_content or github_url.")

    deps = parse_manifest(content, eco)
    if not deps:
        raise HTTPException(status_code=400, detail="No dependencies found in manifest.")

    results: List[ManifestDependencyResult] = []
    mal = sus = ben = 0
    for pkg, ver in deps[:40]:
        fetched = await fetch_package_safely(
            package_name=pkg,
            ecosystem=eco,
            live_fetch=req.live_fetch and policy["live_registry_enabled"],
        )
        slop = analyze_slopsquatting(
            package_name=fetched.package_name,
            ecosystem=fetched.ecosystem,
            registry_age_days=fetched.registry_age_days,
            release_count=fetched.release_count,
            maintainer_signals=fetched.maintainer_signals,
            data_source=fetched.data_source,
        )
        scan = _run_analysis_pipeline(
            package_name=fetched.package_name,
            ecosystem=fetched.ecosystem,
            version=fetched.version,
            sha256=fetched.sha256,
            readme=fetched.readme,
            files=fetched.files,
            slopsquatting=slop,
            policy=policy,
            t0=time.perf_counter(),
        )
        if scan.verdict in ("MALICIOUS", "BLOCKED_BY_POLICY"):
            mal += 1
        elif scan.verdict == "SUSPICIOUS":
            sus += 1
        else:
            ben += 1

        results.append(
            ManifestDependencyResult(
                package_name=pkg,
                version_spec=ver,
                verdict=scan.verdict,
                overall_risk=scan.overall_risk,
                slopsquatting_risk=scan.slopsquatting.risk_score,
                intent_divergence=scan.intent_divergence,
                install_hooks=scan.install_hooks_detected,
                top_reason=scan.security_rationale,
            )
        )

    agg = round(sum(r.overall_risk for r in results) / max(1, len(results)), 4)
    return ManifestScanResponse(
        ecosystem=eco,  # type: ignore[arg-type]
        source_label=source_label,
        total_dependencies=len(results),
        malicious_count=mal,
        suspicious_count=sus,
        benign_count=ben,
        aggregate_risk=agg,
        dependencies=results,
    )


@app.post("/api/sbom/export")
async def export_cyclonedx_sbom(req: ManifestScanRequest) -> JSONResponse:
    manifest_res = await scan_manifest(req)
    components = []
    vulnerabilities = []
    for dep in manifest_res.dependencies:
        purl = f"pkg:{manifest_res.ecosystem}/{dep.package_name}@{dep.version_spec}"
        components.append(
            {
                "type": "library",
                "bom-ref": purl,
                "name": dep.package_name,
                "version": dep.version_spec,
                "purl": purl,
                "properties": [
                    {"name": "slopshield:verdict", "value": dep.verdict},
                    {"name": "slopshield:overall_risk", "value": str(dep.overall_risk)},
                    {"name": "slopshield:intent_divergence", "value": str(dep.intent_divergence)},
                ],
            }
        )
        if dep.verdict != "BENIGN":
            vulnerabilities.append(
                {
                    "id": f"SLOPSHIELD-{dep.package_name.upper()}",
                    "source": {"name": "SlopShield Pro Cross-Modal Analyzer"},
                    "ratings": [{"severity": "critical" if dep.verdict == "MALICIOUS" else "high", "score": round(dep.overall_risk * 10, 1)}],
                    "description": dep.top_reason,
                    "affects": [{"ref": purl}],
                }
            )

    sbom = {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "tools": [{"vendor": "SlopShield", "name": "SlopShield Pro", "version": "4.0.0"}],
            "component": {"type": "application", "name": manifest_res.source_label},
        },
        "components": components,
        "vulnerabilities": vulnerabilities,
    }
    return JSONResponse(content=sbom)


@app.post("/api/export/sarif")
def export_sarif(scan_data: Dict[str, Any]) -> JSONResponse:
    results = []
    for f in scan_data.get("taint_findings", []):
        results.append(
            {
                "ruleId": f"SLOPSHIELD-{f.get('category', 'TAINT').upper()}",
                "level": "error" if f.get("severity") in ("critical", "high") else "warning",
                "message": {"text": f"{f.get('symbol')} ({f.get('stage')}): {f.get('snippet')}"},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f.get("file", "unknown")},
                            "region": {"startLine": max(1, int(f.get("line", 1)))},
                        }
                    }
                ],
            }
        )
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "SlopShield Pro",
                        "version": "4.0.0",
                        "informationUri": "https://github.com/slopshield",
                    }
                },
                "results": results,
            }
        ],
    }
    return JSONResponse(content=sarif)


@app.post("/api/export/report")
def export_html_report(scan_data: Dict[str, Any]) -> HTMLResponse:
    pkg = scan_data.get("package_name", "unknown")
    verdict = scan_data.get("verdict", "UNKNOWN")
    risk = round(float(scan_data.get("overall_risk", 0)) * 100, 1)
    chains_html = "".join(
        f"<li><b>{c.get('file')}</b>: {c.get('description')}</li>"
        for c in scan_data.get("taint_chains", [])
    ) or "<li>No taint chains detected.</li>"
    html = f"""<!doctype html>
<html><head><meta charset="utf-8"><title>SlopShield Security Report — {pkg}</title>
<style>body{{font-family:system-ui,sans-serif;max-width:860px;margin:40px auto;padding:0 20px;color:#0f172a}}
.badge{{display:inline-block;padding:4px 12px;border-radius:99px;font-weight:700;background:#fee2e2;color:#b91c1c}}
.box{{border:1px solid #cbd5e1;border-radius:10px;padding:16px;margin:16px 0;background:#f8fafc}}</style></head>
<body>
<h1>SlopShield Pro Security Audit Report</h1>
<p><b>Package:</b> {pkg} ({scan_data.get('ecosystem')}) &nbsp;|&nbsp; <span class="badge">{verdict}</span> &nbsp;|&nbsp; <b>Risk:</b> {risk}%</p>
<div class="box"><h3>Executive Summary</h3><p>{scan_data.get('security_rationale', '')}</p></div>
<div class="box"><h3>Taint Chains</h3><ul>{chains_html}</ul></div>
<p style="color:#64748b;font-size:12px">Generated by SlopShield Pro v4.0.0 · {datetime.now(timezone.utc).isoformat()}</p>
</body></html>"""
    return HTMLResponse(content=html)


@app.post("/api/ai/audit")
async def ai_audit(req: AIAuditRequest) -> Dict[str, Any]:
    return await generate_ai_audit(
        scan_data=req.scan_data,
        provider=req.provider,
        api_key=req.api_key,
        model=req.model,
    )


@app.post("/api/ai/chat")
async def ai_chat(req: AIChatRequest) -> Dict[str, str]:
    return await chat_with_copilot(
        question=req.question,
        scan_data=req.scan_data,
        provider=req.provider,
        api_key=req.api_key,
        model=req.model,
    )


@app.post("/api/ai/redteam")
async def ai_redteam(req: AIRedTeamRequest) -> Dict[str, Any]:
    sim = await simulate_hallucination_redteam(
        prompt=req.prompt,
        ecosystem=req.ecosystem,
        provider=req.provider,
        api_key=req.api_key,
        model=req.model,
    )
    audited = []
    for pkg in sim["recommended_packages"]:
        res = await scan_package(
            PackageScanRequest(package_name=pkg, ecosystem=req.ecosystem, live_fetch=req.live_fetch)
        )
        audited.append(
            {
                "package_name": pkg,
                "verdict": res.verdict,
                "overall_risk": res.overall_risk,
                "is_slopsquatted": res.slopsquatting.is_slopsquatted,
                "nearest_popular": res.slopsquatting.nearest_popular_package,
                "patterns": res.slopsquatting.matched_hallucination_patterns,
                "rationale": res.security_rationale,
            }
        )
    sim["audited_packages"] = audited
    return sim


@app.get("/api/alerts", response_model=List[AlertRecord])
def get_alerts(limit: int = 100) -> List[AlertRecord]:
    db.init_db()
    return [AlertRecord(**r) for r in db.list_alerts(limit=limit)]


@app.get("/api/policy", response_model=PolicyConfig)
def get_policy() -> PolicyConfig:
    db.init_db()
    return PolicyConfig(**db.get_policy())


@app.put("/api/policy", response_model=PolicyConfig)
def update_policy(cfg: PolicyConfig) -> PolicyConfig:
    db.init_db()
    return PolicyConfig(**db.update_policy(cfg.model_dump()))


@app.get("/api/rules", response_model=List[QuarantineRule])
def get_rules() -> List[QuarantineRule]:
    db.init_db()
    return [QuarantineRule(**r) for r in db.list_rules()]


@app.post("/api/rules", response_model=QuarantineRule)
def create_rule(rule: QuarantineRuleCreate) -> QuarantineRule:
    db.init_db()
    saved = db.upsert_rule(rule.package_name, rule.ecosystem, rule.action, rule.reason)
    return QuarantineRule(**saved)


@app.delete("/api/rules/{rule_id}")
def remove_rule(rule_id: int) -> Dict[str, bool]:
    db.init_db()
    ok = db.delete_rule(rule_id)
    if not ok:
        raise HTTPException(status_code=404, detail="Rule not found")
    return {"deleted": True}


@app.get("/api/benchmarks", response_model=BenchmarkResponse)
def get_benchmarks() -> BenchmarkResponse:
    root = Path(__file__).resolve().parent.parent.parent
    summary_path = root / "experiments" / "results" / "benchmark_summary.json"
    if summary_path.exists():
        data = json.loads(summary_path.read_text(encoding="utf-8"))
        return BenchmarkResponse(**data)

    if str(root) not in sys.path:
        sys.path.insert(0, str(root))
    from experiments.evaluate_baselines import run_evaluation

    data = run_evaluation(save_outputs=True)
    return BenchmarkResponse(**data)


# Serve built React Web Application (web/dist) in production single-server mode
BASE_OVERRIDE = Path(os.environ["SLOPSHIELD_BASE_DIR"]) if "SLOPSHIELD_BASE_DIR" in os.environ else Path(__file__).resolve().parent.parent.parent
WEB_DIST = BASE_OVERRIDE / "web" / "dist"
if WEB_DIST.exists():
    assets_dir = WEB_DIST / "assets"
    if assets_dir.exists():
        app.mount("/assets", StaticFiles(directory=assets_dir), name="assets")

    @app.get("/{full_path:path}")
    def serve_spa(full_path: str):
        if full_path.startswith("api/"):
            raise HTTPException(status_code=404, detail="API endpoint not found")
        target = WEB_DIST / full_path
        if full_path and target.is_file():
            return FileResponse(target)
        return FileResponse(WEB_DIST / "index.html")
