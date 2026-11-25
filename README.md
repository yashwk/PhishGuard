# PhishGuard

Real-time phishing, Business Email Compromise (BEC), smishing, and malicious link detection powered by **Google Gemini Decisions API (`gemini-decision-1`)**.

PhishGuard evaluates messages in a single non-autoregressive prefill pass (zero output tokens, calibrated probabilities) across three surfaces:
- **FastAPI Backend (`backend/`):** Unified parsing for plain text, SMS, raw `.eml`/MIME files, images/PDFs, format-preserving local PII masking, static URL deception checks, 150 RPM / 42k TPM free-tier rate guard, SQLite persistence, and optional Gmail REST API OAuth.
- **Gmail Chrome Extension (`extension/`):** Manifest V3 extension with automatic scan-on-open, 700ms dwell-hover inbox scanning (skipping threads older than 60 days), persistent verdict caching synced with SQLite, inline flagged-link highlights, and automatic/manual Dark & Light themes.
- **Web Dashboard (`dashboard/`):** Monochrome Vite + React + TypeScript console for interactive scanning (text, `.eml`, SMS, image/PDF, rubric vs. direct comparison), scan history feedback, and benchmark visualization.
- **Benchmark Suite (`benchmarks/`):** Reproducible evaluation comparing `gemini-decision-1` (`rubric` vs. `direct`) against a generative LLM baseline (`gemini-3.5-flash-lite`) on accuracy, F1, false-positive rate, calibration, latency, and cost.

See [PLAN.md](./PLAN.md) for architecture and implementation details.

## Setup

### 1. Environment Configuration
```bash
cp .env.example .env
```
Set `GEMINI_API_KEY` in `.env`.

To enable full raw `.eml` retrieval via the Gmail REST API (for `SPF`/`DKIM`/`DMARC` headers and full-fidelity inbox hover scans), also set `GOOGLE_CLIENT_ID`, `GOOGLE_CLIENT_SECRET`, and `GOOGLE_REDIRECT_URI=http://127.0.0.1:8000/api/auth/google/callback` in `.env`.

### 2. Backend (`uv`)
```bash
cd backend
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Run backend tests:
```bash
cd backend
.venv/bin/pytest -v
```

### 3. Web Dashboard
```bash
cd dashboard
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```
Open `http://127.0.0.1:5173/`.

### 4. Gmail Chrome Extension (Manifest V3)
```bash
cd extension
npm install
npm run build
```
1. Open `chrome://extensions` and enable **Developer mode**.
2. Click **Load unpacked** and select `PhishGuard/extension/dist`.
3. Open the extension popup to configure strategy (`rubric` / `direct`), theme (`auto` / `dark` / `light`), hover-scan, PII masking, or connect Gmail REST API OAuth.

## Benchmark Runner
Run an offline dry-run or live comparison against `sample_corpus.jsonl`:
```bash
cd backend
.venv/bin/python ../benchmarks/run_benchmark.py --dry-run --name "dry-run-smoke"
.venv/bin/python ../benchmarks/run_benchmark.py --dataset ../benchmarks/datasets/sample_corpus.jsonl --name "live-starter"
```
Results are saved to SQLite (`data/phishguard.db`) for the Dashboard **Benchmarks** tab and exported as JSON/CSV under `benchmarks/results/`.
