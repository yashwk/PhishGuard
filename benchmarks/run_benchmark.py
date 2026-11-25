"""CLI runner for comparing Gemini Decision 1 (rubric vs. direct) and a generative LLM baseline."""

import argparse
import asyncio
import csv
from datetime import datetime, timezone
import json
from pathlib import Path
import random
import sys
import uuid

import aiosqlite

ROOT_DIR = Path(__file__).resolve().parents[1]
BACKEND_DIR = ROOT_DIR / "backend"
BENCHMARKS_DIR = ROOT_DIR / "benchmarks"
if str(BACKEND_DIR) not in sys.path:
    sys.path.insert(0, str(BACKEND_DIR))
if str(BENCHMARKS_DIR) not in sys.path:
    sys.path.insert(0, str(BENCHMARKS_DIR))

from app.config import get_settings
from app.db import PhishGuardDB
from app.parsers.pii_masker import mask_envelope_pii
from app.parsers.sms_parser import parse_text_message
from app.providers.gemini_decision import GeminiDecisionProvider
from app.schemas import Channel, QuestionMode, ThreatCategory
from app.services.scanner import derive_verdict
from baselines.gemini_llm import GeminiGenerativeBaseline
from metrics import compute_model_metrics


DEFAULT_DATASET = BENCHMARKS_DIR / "datasets" / "sample_corpus.jsonl"
RESULTS_DIR = BENCHMARKS_DIR / "results"


def load_jsonl_dataset(path: Path, max_samples: int) -> list[dict]:
    rows: list[dict] = []
    with path.open("r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if not line:
                continue
            rows.append(json.loads(line))
    if max_samples > 0:
        rows = rows[:max_samples]
    return rows


def _mock_eval(sample: dict, model_key: str) -> dict:
    """Deterministic offline simulation for dry-run verification."""
    rng = random.Random(f"{sample['id']}:{model_key}")
    gt = int(sample["ground_truth_malicious"])
    gt_cat = sample["ground_truth_category"]

    if model_key.startswith("gemini_decision"):
        base_prob = 0.91 if gt else 0.08
        latency = rng.uniform(140.0, 230.0)
        in_tok, out_tok = (260 if "rubric" in model_key else 185), 0
        cost = (in_tok / 1_000_000.0) * 0.10
    else:
        base_prob = 0.90 if gt else 0.09
        latency = rng.uniform(620.0, 1150.0)
        in_tok, out_tok = 220, 65
        cost = (in_tok / 1_000_000.0) * 0.075 + (out_tok / 1_000_000.0) * 0.30

    prob = max(0.01, min(0.99, base_prob + rng.uniform(-0.08, 0.08)))
    risk = round(prob * 4.0, 4)
    verdict = "Malicious" if prob >= 0.70 else ("Suspicious" if prob >= 0.35 else "Safe")
    return {
        "predicted_malicious_prob": round(prob, 4),
        "predicted_verdict": verdict,
        "predicted_category": gt_cat if prob >= 0.5 or gt == 0 else ThreatCategory.BENIGN.value,
        "risk_score": risk,
        "confidence": round(max(prob, 1.0 - prob), 4),
        "latency_ms": round(latency, 2),
        "input_tokens": in_tok,
        "output_tokens": out_tok,
        "estimated_cost_usd": round(cost, 8),
        "error": None,
    }


async def run_benchmark_async(args: argparse.Namespace) -> dict:
    settings = get_settings()
    db = PhishGuardDB(settings.phishguard_db_path)
    await db.init()

    samples = load_jsonl_dataset(args.dataset, args.max_samples)
    if not samples:
        raise ValueError(f"No samples found in {args.dataset}")

    gemini_provider = GeminiDecisionProvider(settings.gemini_api_key, settings.gemini_decision_model)
    llm_baseline = GeminiGenerativeBaseline(settings.gemini_api_key, settings.gemini_baseline_model)

    sem = asyncio.Semaphore(max(1, args.concurrency))
    all_records: dict[str, list[dict]] = {m: [] for m in args.models}

    async def eval_one(sample: dict, model_key: str) -> dict:
        provider_tag, mode_tag = (model_key.split(":", 1) + ["rubric"])[:2]
        base_row = {
            "sample_id": sample["id"],
            "model_key": model_key,
            "provider": provider_tag,
            "mode": mode_tag,
            "ground_truth_malicious": int(sample["ground_truth_malicious"]),
            "ground_truth_category": sample["ground_truth_category"],
        }

        if args.dry_run:
            return {**base_row, **_mock_eval(sample, model_key)}

        channel = Channel(sample.get("channel", "email_text"))
        envelope = parse_text_message(
            channel=channel,
            body_text=sample["body_text"],
            subject=sample.get("subject"),
            sender_display=sample.get("sender_display"),
            sender_address=sample.get("sender_address"),
        )
        envelope = mask_envelope_pii(envelope, enabled=args.mask_pii)

        async with sem:
            last_exc: Exception | None = None
            for attempt in range(3):
                try:
                    if args.delay_ms > 0:
                        await asyncio.sleep(args.delay_ms / 1000.0)
                    if provider_tag == "gemini_decision":
                        mode = QuestionMode(mode_tag)
                        res = await gemini_provider.evaluate(envelope, mode=mode)
                        verdict = derive_verdict(res, settings).value
                    elif provider_tag == "gemini_llm":
                        res = await llm_baseline.evaluate(envelope)
                        verdict = derive_verdict(res, settings).value
                    else:
                        raise ValueError(f"Unknown model key '{model_key}'")

                    return {
                        **base_row,
                        "predicted_malicious_prob": res.is_malicious_prob,
                        "predicted_verdict": verdict,
                        "predicted_category": res.threat_category.value,
                        "risk_score": res.risk_score,
                        "confidence": res.confidence,
                        "latency_ms": res.latency_ms,
                        "input_tokens": res.input_tokens,
                        "output_tokens": res.output_tokens,
                        "estimated_cost_usd": res.estimated_cost_usd,
                        "error": None,
                    }
                except Exception as exc:
                    last_exc = exc
                    msg = str(exc).lower()
                    is_rate_limit = "429" in msg or "rate" in msg or "quota" in msg or "resource_exhausted" in msg
                    if is_rate_limit and attempt < 2:
                        await asyncio.sleep(2.0 * (attempt + 1))
                        continue
                    break

            return {
                **base_row,
                "predicted_malicious_prob": None,
                "predicted_verdict": None,
                "predicted_category": None,
                "risk_score": None,
                "confidence": None,
                "latency_ms": None,
                "input_tokens": 0,
                "output_tokens": 0,
                "estimated_cost_usd": 0.0,
                "error": str(last_exc),
            }

    tasks = [eval_one(sample, model_key) for model_key in args.models for sample in samples]
    results = await asyncio.gather(*tasks)
    for row in results:
        all_records[row["model_key"]].append(row)

    summary_metrics = {
        model_key: compute_model_metrics(rows, threshold=args.threshold)
        for model_key, rows in all_records.items()
    }

    run_id = f"bench_{datetime.now(timezone.utc).strftime('%Y%m%d_%H%M%S')}_{uuid.uuid4().hex[:6]}"
    created_at = datetime.now(timezone.utc).isoformat()
    run_name = args.name or f"{args.dataset.stem} ({'dry-run' if args.dry_run else 'live'})"
    config = {
        "models": args.models,
        "dataset": str(args.dataset),
        "threshold": args.threshold,
        "mask_pii": args.mask_pii,
        "dry_run": args.dry_run,
    }

    async with aiosqlite.connect(settings.phishguard_db_path) as conn:
        await conn.execute(
            """
            INSERT INTO benchmark_runs (id, name, created_at, dataset_name, sample_count, config_json, summary_metrics_json)
            VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                run_id,
                run_name,
                created_at,
                args.dataset.name,
                len(samples),
                json.dumps(config),
                json.dumps(summary_metrics),
            ),
        )
        await conn.executemany(
            """
            INSERT INTO benchmark_items (
                run_id, sample_id, model_key, provider, mode,
                ground_truth_malicious, ground_truth_category,
                predicted_malicious_prob, predicted_verdict, predicted_category,
                risk_score, confidence, latency_ms, input_tokens, output_tokens,
                estimated_cost_usd, error
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    run_id,
                    r["sample_id"],
                    r["model_key"],
                    r["provider"],
                    r["mode"],
                    r["ground_truth_malicious"],
                    r["ground_truth_category"],
                    r["predicted_malicious_prob"],
                    r["predicted_verdict"],
                    r["predicted_category"],
                    r["risk_score"],
                    r["confidence"],
                    r["latency_ms"],
                    r["input_tokens"],
                    r["output_tokens"],
                    r["estimated_cost_usd"],
                    r["error"],
                )
                for r in results
            ],
        )
        await conn.commit()

    RESULTS_DIR.mkdir(parents=True, exist_ok=True)
    json_path = RESULTS_DIR / f"{run_id}.json"
    csv_path = RESULTS_DIR / f"{run_id}.csv"

    export_payload = {
        "id": run_id,
        "name": run_name,
        "created_at": created_at,
        "dataset_name": args.dataset.name,
        "sample_count": len(samples),
        "config": config,
        "summary_metrics": summary_metrics,
    }
    json_path.write_text(json.dumps(export_payload, indent=2), encoding="utf-8")

    with csv_path.open("w", newline="", encoding="utf-8") as csv_file:
        fieldnames = ["model_key", *next(iter(summary_metrics.values())).keys()]
        writer = csv.DictWriter(csv_file, fieldnames=fieldnames)
        writer.writeheader()
        for model_key, metrics in summary_metrics.items():
            writer.writerow({"model_key": model_key, **metrics})

    print(f"Benchmark run saved: {run_id}")
    print(f"JSON export: {json_path}")
    print(f"CSV export:  {csv_path}")
    print(json.dumps(summary_metrics, indent=2))
    return export_payload


def main() -> None:
    parser = argparse.ArgumentParser(description="Run PhishGuard comparative benchmark.")
    parser.add_argument("--dataset", type=Path, default=DEFAULT_DATASET)
    parser.add_argument(
        "--models",
        nargs="+",
        default=[
            "gemini_decision:rubric",
            "gemini_decision:direct",
            "gemini_llm:baseline",
        ],
    )
    parser.add_argument("--max-samples", type=int, default=100)
    parser.add_argument("--concurrency", type=int, default=2)
    parser.add_argument("--delay-ms", type=int, default=150)
    parser.add_argument("--threshold", type=float, default=0.5)
    parser.add_argument("--mask-pii", action="store_true", default=True)
    parser.add_argument("--no-mask-pii", dest="mask_pii", action="store_false")
    parser.add_argument("--dry-run", action="store_true", help="Run deterministic offline simulation.")
    parser.add_argument("--name", type=str, default="")
    args = parser.parse_args()
    asyncio.run(run_benchmark_async(args))


if __name__ == "__main__":
    main()
