"""Evaluation metrics for PhishGuard benchmarks."""

from typing import Any
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    brier_score_loss,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def compute_ece(y_true: np.ndarray, y_prob: np.ndarray, n_bins: int = 10) -> float:
    """Compute Expected Calibration Error across uniform probability bins."""
    if len(y_true) == 0:
        return 0.0
    bins = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    n = len(y_true)
    for i in range(n_bins):
        lo, hi = bins[i], bins[i + 1]
        if i == n_bins - 1:
            mask = (y_prob >= lo) & (y_prob <= hi)
        else:
            mask = (y_prob >= lo) & (y_prob < hi)
        if not np.any(mask):
            continue
        bin_acc = float(np.mean(y_true[mask]))
        bin_conf = float(np.mean(y_prob[mask]))
        ece += (np.sum(mask) / n) * abs(bin_acc - bin_conf)
    return round(float(ece), 4)


def compute_model_metrics(records: list[dict[str, Any]], threshold: float = 0.5) -> dict[str, Any]:
    """Compute classification, calibration, latency, and cost metrics for one model key."""
    valid = [r for r in records if not r.get("error") and r.get("predicted_malicious_prob") is not None]
    if not valid:
        return {
            "evaluated_count": 0,
            "error_count": len(records),
        }

    y_true = np.array([int(r["ground_truth_malicious"]) for r in valid], dtype=int)
    y_prob = np.clip(np.array([float(r["predicted_malicious_prob"]) for r in valid], dtype=float), 0.0, 1.0)
    y_pred = (y_prob >= threshold).astype(int)

    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    roc_auc = None
    if len(np.unique(y_true)) == 2:
        roc_auc = round(float(roc_auc_score(y_true, y_prob)), 4)

    latencies = np.array([float(r["latency_ms"]) for r in valid], dtype=float)
    in_tokens = [int(r.get("input_tokens") or 0) for r in valid]
    out_tokens = [int(r.get("output_tokens") or 0) for r in valid]
    costs = [float(r.get("estimated_cost_usd") or 0.0) for r in valid]
    total_cost = sum(costs)

    return {
        "evaluated_count": len(valid),
        "error_count": len(records) - len(valid),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "accuracy": round(float(accuracy_score(y_true, y_pred)), 4),
        "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
        "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
        "f1": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "roc_auc": roc_auc,
        "brier_score": round(float(brier_score_loss(y_true, y_prob)), 4),
        "ece": compute_ece(y_true, y_prob),
        "latency_mean_ms": round(float(np.mean(latencies)), 2),
        "latency_p50_ms": round(float(np.percentile(latencies, 50)), 2),
        "latency_p95_ms": round(float(np.percentile(latencies, 95)), 2),
        "avg_input_tokens": round(float(np.mean(in_tokens)), 1),
        "avg_output_tokens": round(float(np.mean(out_tokens)), 1),
        "total_cost_usd": round(total_cost, 6),
        "cost_per_1k_usd": round((total_cost / len(valid)) * 1000.0, 4),
    }
