from __future__ import annotations

from typing import Any, Dict, List, Literal, Optional
from pydantic import BaseModel, Field


Ecosystem = Literal["pypi", "npm"]
Verdict = Literal["BENIGN", "SUSPICIOUS", "MALICIOUS", "BLOCKED_BY_POLICY"]


class PackageScanRequest(BaseModel):
    package_name: str = Field(..., min_length=1, max_length=200)
    ecosystem: Ecosystem = "pypi"
    version: Optional[str] = None
    live_fetch: bool = True


class CodeScanRequest(BaseModel):
    filename: str = "snippet.py"
    ecosystem: Ecosystem = "pypi"
    readme_text: str = ""
    code: str = Field(..., min_length=1)


class ManifestScanRequest(BaseModel):
    ecosystem: Ecosystem = "pypi"
    manifest_content: Optional[str] = None
    github_url: Optional[str] = None
    live_fetch: bool = False


class ComparePackagesRequest(BaseModel):
    suspect_package: str = Field(..., min_length=1)
    baseline_package: str = Field(..., min_length=1)
    ecosystem: Ecosystem = "pypi"
    live_fetch: bool = False


class AIAuditRequest(BaseModel):
    scan_data: Dict[str, Any]
    provider: Literal["local", "gemini", "openai", "ollama"] = "local"
    api_key: Optional[str] = None
    model: Optional[str] = None


class AIChatRequest(BaseModel):
    question: str = Field(..., min_length=1)
    scan_data: Dict[str, Any]
    provider: Literal["local", "gemini", "openai", "ollama"] = "local"
    api_key: Optional[str] = None
    model: Optional[str] = None


class AIRedTeamRequest(BaseModel):
    prompt: str = Field(..., min_length=3)
    ecosystem: Ecosystem = "pypi"
    provider: Literal["local", "gemini", "openai", "ollama"] = "local"
    api_key: Optional[str] = None
    model: Optional[str] = None
    live_fetch: bool = False


class WatchlistCreate(BaseModel):
    target_type: Literal["package", "github_repo"] = "package"
    target_value: str = Field(..., min_length=1)
    ecosystem: Ecosystem = "pypi"


class WatchlistItem(BaseModel):
    id: int
    target_type: str
    target_value: str
    ecosystem: str
    last_checked_at: Optional[str] = None
    last_verdict: str
    last_risk: float
    ai_triage_summary: str
    created_at: str


class MonitorStatus(BaseModel):
    active: bool
    interval_seconds: int
    total_sweeps: int
    last_sweep_at: Optional[str] = None
    watched_count: int
    cached_scans: int
    total_alerts: int


class MITREMapping(BaseModel):
    tactic: str
    technique_id: str
    technique_name: str


class TaintFinding(BaseModel):
    id: str
    file: str
    line: int
    stage: Literal["source", "transform", "sink", "install_hook"]
    category: str
    symbol: str
    severity: Literal["low", "medium", "high", "critical"]
    snippet: str
    entropy: float = 0.0


class TaintChain(BaseModel):
    chain_id: str
    file: str
    source: str
    transform: Optional[str] = None
    sink: str
    severity: Literal["high", "critical"]
    description: str
    lines: List[int]


class CapabilityMatrixRow(BaseModel):
    capability: str
    declared_in_readme: bool
    observed_in_ast: bool
    status: Literal["aligned", "stealth_undocumented", "unused_claim", "absent"]


class SlopsquattingReport(BaseModel):
    risk_score: float
    is_slopsquatted: bool
    nearest_popular_package: Optional[str] = None
    edit_distance: Optional[int] = None
    matched_hallucination_patterns: List[str] = Field(default_factory=list)
    registry_age_days: Optional[int] = None
    release_count: Optional[int] = None
    maintainer_signals: List[str] = Field(default_factory=list)
    data_source: Literal["live_registry", "synthetic_benchmark", "code_snippet"] = "synthetic_benchmark"


class FileEntropyReport(BaseModel):
    file: str
    shannon_entropy: float
    max_literal_entropy: float
    obfuscation_flagged: bool


class PackageScanResponse(BaseModel):
    package_name: str
    ecosystem: Ecosystem
    version: str
    sha256: str
    verdict: Verdict
    overall_risk: float
    slopsquatting: SlopsquattingReport
    intent_divergence: float
    hgat_score: float
    declared_capabilities: List[str]
    observed_capabilities: List[str]
    capability_matrix: List[CapabilityMatrixRow]
    mitre_ttps: List[MITREMapping] = Field(default_factory=list)
    security_rationale: str
    taint_findings: List[TaintFinding]
    taint_chains: List[TaintChain]
    entropy_reports: List[FileEntropyReport]
    install_hooks_detected: List[str]
    decoded_payloads: List[str] = Field(default_factory=list)
    source_files: Dict[str, str]
    readme_excerpt: str
    scan_latency_ms: float
    cached: bool = False


class ManifestDependencyResult(BaseModel):
    package_name: str
    version_spec: str
    verdict: Verdict
    overall_risk: float
    slopsquatting_risk: float
    intent_divergence: float
    install_hooks: List[str]
    top_reason: str


class ManifestScanResponse(BaseModel):
    ecosystem: Ecosystem
    source_label: str
    total_dependencies: int
    malicious_count: int
    suspicious_count: int
    benign_count: int
    aggregate_risk: float
    dependencies: List[ManifestDependencyResult]


class PolicyConfig(BaseModel):
    block_threshold: float = Field(0.70, ge=0.1, le=0.99)
    warn_threshold: float = Field(0.40, ge=0.05, le=0.95)
    block_hallucination_suffixes: bool = True
    block_install_hooks: bool = True
    live_registry_enabled: bool = True


class QuarantineRuleCreate(BaseModel):
    package_name: str = Field(..., min_length=1)
    ecosystem: Ecosystem = "pypi"
    action: Literal["BLOCK", "ALLOW"] = "BLOCK"
    reason: str = "Manual security policy rule"


class QuarantineRule(QuarantineRuleCreate):
    id: int
    created_at: str


class AlertRecord(BaseModel):
    id: int
    package_name: str
    ecosystem: str
    verdict: str
    overall_risk: float
    intent_divergence: float
    slopsquatting_risk: float
    summary: str
    created_at: str


class BenchmarkMetric(BaseModel):
    model_name: str
    precision: float
    recall: float
    f1_score: float
    fpr: float
    auc_roc: float
    mean_latency_ms: float


class BenchmarkResponse(BaseModel):
    dataset_name: str
    total_samples: int
    malicious_samples: int
    benign_samples: int
    metrics: List[BenchmarkMetric]
    ablation_notes: List[str]
    confusion_matrix: Dict[str, int]
