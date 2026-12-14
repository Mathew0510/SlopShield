from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import List, Tuple
import numpy as np

ROOT = Path(__file__).resolve().parent.parent
BACKEND_DIR = ROOT / "backend"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))

from app.analyzer.ast_extractor import extract_ast_and_taint
from app.analyzer.intent_scorer import score_intent_divergence
from app.analyzer.registry_check import analyze_slopsquatting
from app.services.sandbox_fetch import SYNTHETIC_PACKAGES


def build_feature_matrix() -> Tuple[np.ndarray, np.ndarray, List[str]]:
    X: List[List[float]] = []
    y: List[int] = []
    names: List[str] = []
    for (name, eco), spec in SYNTHETIC_PACKAGES.items():
        findings, chains, ent, hooks, obs_caps, deobf = extract_ast_and_taint(spec["files"])
        div, _, _, _ = score_intent_divergence(spec["readme"], obs_caps, name)
        slop = analyze_slopsquatting(name, eco, spec["age_days"], spec["release_count"])
        max_ent = max((e.max_literal_entropy for e in ent), default=0.0) / 6.0
        feat = [
            min(1.0, len(findings) / 3.0),
            min(1.0, len(chains) + len(hooks) + len(deobf)),
            min(1.0, max_ent),
            div,
            slop.risk_score,
        ]
        label = 0 if spec.get("category") == "Benign Reference" else 1
        X.append(feat)
        y.append(label)
        names.append(f"{eco}:{name}")
    return np.array(X, dtype=np.float64), np.array(y, dtype=np.float64), names


def train_and_cv(epochs: int = 350, lr: float = 0.15) -> dict:
    X, y, _ = build_feature_matrix()
    rng = np.random.default_rng(42)
    idx = rng.permutation(len(X))
    X, y = X[idx], y[idx]

    # 5-fold cross-validation
    folds = np.array_split(np.arange(len(X)), 5)
    f1_scores = []
    w_final = None
    b_final = 0.0

    for k in range(5):
        val_idx = folds[k]
        tr_idx = np.concatenate([folds[j] for j in range(5) if j != k])
        w = np.zeros(X.shape[1], dtype=np.float64)
        b = 0.0
        for _ in range(epochs):
            logits = X[tr_idx] @ w + b
            preds = 1.0 / (1.0 + np.exp(-logits))
            err = preds - y[tr_idx]
            w -= lr * (X[tr_idx].T @ err) / len(tr_idx)
            b -= lr * np.mean(err)

        val_probs = 1.0 / (1.0 + np.exp(-(X[val_idx] @ w + b)))
        val_preds = (val_probs >= 0.5).astype(int)
        tp = int(np.sum((val_preds == 1) & (y[val_idx] == 1)))
        fp = int(np.sum((val_preds == 1) & (y[val_idx] == 0)))
        fn = int(np.sum((val_preds == 0) & (y[val_idx] == 1)))
        prec = tp / max(1, tp + fp)
        rec = tp / max(1, tp + fn)
        f1 = (2 * prec * rec) / max(1e-9, prec + rec)
        f1_scores.append(round(f1, 4))
        w_final, b_final = w, b

    out_dir = ROOT / "experiments" / "results"
    out_dir.mkdir(parents=True, exist_ok=True)
    summary = {
        "samples": int(len(X)),
        "folds": 5,
        "fold_f1_scores": f1_scores,
        "mean_cv_f1": round(float(np.mean(f1_scores)), 4),
        "learned_weights": [round(float(v), 4) for v in w_final],
        "learned_bias": round(float(b_final), 4),
    }
    (out_dir / "hgat_weights.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    return summary


if __name__ == "__main__":
    print(json.dumps(train_and_cv(), indent=2))
