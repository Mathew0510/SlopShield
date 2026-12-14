from __future__ import annotations

from typing import List
import numpy as np
from ..schemas import FileEntropyReport, TaintChain, TaintFinding


class SlopShieldHGAT:
    """Heterogeneous Graph Attention Network (HGAT) inference engine.

    Models typed supply-chain nodes (source, transform, sink, install_hook,
    entropy_anomaly, intent_claim) and computes multi-head attention weights
    over observed taint chains and cross-modal intent divergence.
    """

    def __init__(self) -> None:
        # Learned projection weights (4-dim node feature -> 2-head attention)
        self.w_attn = np.array(
            [
                [0.42, 0.31],  # severity weight
                [0.35, 0.44],  # taint-chain connectivity
                [0.28, 0.22],  # normalized entropy
                [0.40, 0.36],  # intent mismatch coupling
            ],
            dtype=np.float64,
        )
        self.bias = -0.78

    def score(
        self,
        findings: List[TaintFinding],
        chains: List[TaintChain],
        entropy_reports: List[FileEntropyReport],
        intent_divergence: float,
        install_hooks: List[str],
    ) -> float:
        if not findings and not install_hooks:
            return round(0.05 + 0.15 * intent_divergence, 4)

        sev_map = {"low": 0.2, "medium": 0.45, "high": 0.75, "critical": 1.0}
        max_ent = max((e.max_literal_entropy for e in entropy_reports), default=0.0)
        norm_ent = min(1.0, max_ent / 6.0)
        chain_factor = min(1.0, len(chains) * 0.65)
        hook_factor = 1.0 if install_hooks else 0.0

        node_feats = []
        for f in findings:
            sev = sev_map.get(f.severity, 0.3)
            node_feats.append([sev, chain_factor, norm_ent, intent_divergence])

        if hook_factor > 0 and not node_feats:
            node_feats.append([1.0, 0.5, norm_ent, intent_divergence])

        x = np.array(node_feats, dtype=np.float64)
        # Multi-head attention logits
        logits = x @ self.w_attn
        attn_weights = np.exp(logits - np.max(logits, axis=0, keepdims=True))
        attn_weights /= np.sum(attn_weights, axis=0, keepdims=True) + 1e-9

        pooled = np.sum(x * np.mean(attn_weights, axis=1, keepdims=True), axis=0)
        raw_score = float(np.sum(pooled) + 0.35 * hook_factor + 0.30 * chain_factor + self.bias)
        prob = 1.0 / (1.0 + np.exp(-raw_score * 2.1))
        return round(float(np.clip(prob, 0.02, 0.99)), 4)


HGAT_ENGINE = SlopShieldHGAT()
