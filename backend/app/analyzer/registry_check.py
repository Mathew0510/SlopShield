from __future__ import annotations

from typing import List, Optional, Tuple
from ..schemas import SlopsquattingReport

POPULAR_PYPI = [
    "requests", "numpy", "pandas", "fastapi", "uvicorn", "pydantic", "django",
    "flask", "scipy", "torch", "scikit-learn", "beautifulsoup4", "httpx",
    "python-dateutil", "cryptography", "boto3", "pyyaml", "pillow", "pytest",
    "aiohttp", "sqlalchemy", "celery", "redis", "openai", "langchain",
]

POPULAR_NPM = [
    "lodash", "express", "react", "axios", "chalk", "commander", "moment",
    "dayjs", "typescript", "webpack", "vite", "next", "dotenv", "uuid",
    "jsonwebtoken", "mongoose", "cors", "zod", "tailwindcss", "lucide-react",
]

HALLUCINATION_SUFFIXES = (
    "-ai", "-helper", "-utils", "-wrapper", "-sdk", "-client", "-pro",
    "-plus", "-fast", "-easy", "-gpt", "-llm", "-lib", "-tool",
)
HALLUCINATION_PREFIXES = ("auto-", "py-", "ai-", "smart-", "fast-")


def _damerau_levenshtein(a: str, b: str) -> int:
    la, lb = len(a), len(b)
    d = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        d[i][0] = i
    for j in range(lb + 1):
        d[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            d[i][j] = min(
                d[i - 1][j] + 1,
                d[i][j - 1] + 1,
                d[i - 1][j - 1] + cost,
            )
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + cost)
    return d[la][lb]


def analyze_slopsquatting(
    package_name: str,
    ecosystem: str,
    registry_age_days: Optional[int] = None,
    release_count: Optional[int] = None,
    maintainer_signals: Optional[List[str]] = None,
    data_source: str = "synthetic_benchmark",
) -> SlopsquattingReport:
    name = package_name.strip().lower()
    corpus = POPULAR_PYPI if ecosystem == "pypi" else POPULAR_NPM
    signals = list(maintainer_signals or [])

    if name in corpus:
        return SlopsquattingReport(
            risk_score=0.02,
            is_slopsquatted=False,
            nearest_popular_package=name,
            edit_distance=0,
            matched_hallucination_patterns=[],
            registry_age_days=registry_age_days,
            release_count=release_count,
            maintainer_signals=signals,
            data_source=data_source,  # type: ignore[arg-type]
        )

    matched_patterns: List[str] = []
    stripped = name
    for sfx in HALLUCINATION_SUFFIXES:
        if name.endswith(sfx):
            matched_patterns.append(f"LLM suffix '{sfx}'")
            stripped = stripped[: -len(sfx)]
            break
    for pfx in HALLUCINATION_PREFIXES:
        if name.startswith(pfx):
            matched_patterns.append(f"LLM prefix '{pfx}'")
            stripped = stripped[len(pfx) :]
            break

    best_pkg: Optional[str] = None
    best_dist = 999
    for cand in corpus:
        d_raw = _damerau_levenshtein(name, cand)
        d_strip = _damerau_levenshtein(stripped, cand)
        d = min(d_raw, d_strip)
        if d < best_dist:
            best_dist = d
            best_pkg = cand

    score = 0.05
    if best_dist <= 2 and best_pkg is not None:
        score += 0.45 if best_dist == 1 else 0.32
    elif best_dist == 3:
        score += 0.14

    if matched_patterns:
        score += 0.28

    if registry_age_days is not None and registry_age_days < 14:
        score += 0.20
    if release_count is not None and release_count <= 1:
        score += 0.12

    score = round(min(0.99, score), 4)
    is_slop = score >= 0.40 or (len(matched_patterns) > 0 and best_dist <= 2)

    return SlopsquattingReport(
        risk_score=score,
        is_slopsquatted=is_slop,
        nearest_popular_package=best_pkg,
        edit_distance=best_dist if best_pkg else None,
        matched_hallucination_patterns=matched_patterns,
        registry_age_days=registry_age_days,
        release_count=release_count,
        maintainer_signals=signals,
        data_source=data_source,  # type: ignore[arg-type]
    )
