"""Helpers to convert public SMS/email datasets into PhishGuard's JSONL schema."""

import argparse
import csv
import json
from pathlib import Path
import random


def convert_uci_sms(input_path: Path, output_path: Path, limit: int, seed: int) -> int:
    """Convert UCI SMS Spam Collection tab-separated file (label\\ttext) to JSONL."""
    rows = []
    with input_path.open("r", encoding="utf-8", errors="replace") as f:
        for idx, line in enumerate(f):
            parts = line.rstrip("\n").split("\t", 1)
            if len(parts) != 2:
                continue
            label, text = parts[0].strip().lower(), parts[1].strip()
            is_mal = 1 if label in {"spam", "smishing", "phish", "1"} else 0
            rows.append(
                {
                    "id": f"uci_sms_{idx}",
                    "channel": "sms",
                    "subject": None,
                    "sender_display": None,
                    "sender_address": None,
                    "body_text": text,
                    "ground_truth_malicious": is_mal,
                    "ground_truth_category": "smishing" if is_mal else "benign",
                }
            )
    return _sample_and_write(rows, output_path, limit, seed)


def convert_email_csv(
    input_path: Path,
    output_path: Path,
    text_col: str,
    label_col: str,
    subject_col: str | None,
    limit: int,
    seed: int,
) -> int:
    """Convert a labeled email CSV (e.g., Nazario, Enron, SpamAssassin) to JSONL."""
    rows = []
    with input_path.open("r", encoding="utf-8", errors="replace") as f:
        reader = csv.DictReader(f)
        for idx, row in enumerate(reader):
            body = (row.get(text_col) or "").strip()
            if not body:
                continue
            raw_label = str(row.get(label_col, "")).strip().lower()
            is_mal = 1 if raw_label in {"1", "phishing", "phish", "spam", "malicious", "true"} else 0
            rows.append(
                {
                    "id": f"email_csv_{idx}",
                    "channel": "email_text",
                    "subject": (row.get(subject_col) or "").strip() or None if subject_col else None,
                    "sender_display": None,
                    "sender_address": None,
                    "body_text": body[:8000],
                    "ground_truth_malicious": is_mal,
                    "ground_truth_category": "credential_phishing" if is_mal else "benign",
                }
            )
    return _sample_and_write(rows, output_path, limit, seed)


def _sample_and_write(rows: list[dict], output_path: Path, limit: int, seed: int) -> int:
    rng = random.Random(seed)
    if limit > 0 and len(rows) > limit:
        pos = [r for r in rows if r["ground_truth_malicious"] == 1]
        neg = [r for r in rows if r["ground_truth_malicious"] == 0]
        half = limit // 2
        sampled = rng.sample(pos, min(half, len(pos))) + rng.sample(neg, min(limit - min(half, len(pos)), len(neg)))
        rng.shuffle(sampled)
        rows = sampled

    output_path.parent.mkdir(parents=True, exist_ok=True)
    with output_path.open("w", encoding="utf-8") as out:
        for row in rows:
            out.write(json.dumps(row, ensure_ascii=False) + "\n")
    return len(rows)


def main() -> None:
    parser = argparse.ArgumentParser(description="Prepare public corpora into PhishGuard JSONL.")
    sub = parser.add_subparsers(dest="format", required=True)

    sms_p = sub.add_parser("uci-sms", help="Convert UCI SMSSpamCollection TSV file")
    sms_p.add_argument("--input", type=Path, required=True)
    sms_p.add_argument("--output", type=Path, required=True)
    sms_p.add_argument("--limit", type=int, default=200)
    sms_p.add_argument("--seed", type=int, default=42)

    eml_p = sub.add_parser("email-csv", help="Convert labeled email CSV file")
    eml_p.add_argument("--input", type=Path, required=True)
    eml_p.add_argument("--output", type=Path, required=True)
    eml_p.add_argument("--text-col", default="text")
    eml_p.add_argument("--label-col", default="label")
    eml_p.add_argument("--subject-col", default=None)
    eml_p.add_argument("--limit", type=int, default=200)
    eml_p.add_argument("--seed", type=int, default=42)

    args = parser.parse_args()
    if args.format == "uci-sms":
        count = convert_uci_sms(args.input, args.output, args.limit, args.seed)
    else:
        count = convert_email_csv(
            args.input, args.output, args.text_col, args.label_col, args.subject_col, args.limit, args.seed
        )
    print(f"Wrote {count} samples to {args.output}")


if __name__ == "__main__":
    main()
