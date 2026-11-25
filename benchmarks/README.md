# PhishGuard Benchmark Suite

Comparative evaluation runner measuring latency, token cost, classification accuracy, and probability calibration across:
- **System 1 Decision Model:** `gemini-decision-1` (`rubric` 9-question multi-signal pass vs. `direct` 3-question pass)
- **Generative LLM Baseline (benchmark-only):** `gemini-3.5-flash-lite` via the Interactions API (`store=False`)

## Metrics Recorded
- **Detection:** Accuracy, Precision, Recall, F1, False Positive Rate (FPR), ROC-AUC
- **Calibration:** Brier Score, Expected Calibration Error (ECE, 10 bins)
- **Efficiency:** Mean / p50 / p95 latency (ms), average input & output tokens, estimated cost per 1,000 messages (USD)

## Usage

1. Offline dry-run verification (deterministic mock predictions, zero API calls):
   ```bash
   cd ../backend
   .venv/bin/python ../benchmarks/run_benchmark.py --dry-run --name "dry-run-smoke"
   ```

2. Live comparison on the included starter corpus (requires `GEMINI_API_KEY` in `.env`):
   ```bash
   cd ../backend
   .venv/bin/python ../benchmarks/run_benchmark.py \
     --dataset ../benchmarks/datasets/sample_corpus.jsonl \
     --models gemini_decision:rubric gemini_decision:direct gemini_llm:baseline \
     --name "starter-comparison"
   ```

3. Convert larger public datasets (UCI SMS Spam TSV or labeled email CSVs) into JSONL:
   ```bash
   .venv/bin/python ../benchmarks/datasets/prepare_datasets.py --help
   ```

Results are stored in SQLite (`data/phishguard.db`) for display in the Dashboard **Benchmarks** tab and exported to `benchmarks/results/<run_id>.json` and `benchmarks/results/<run_id>.csv`.
