# PhishGuard Architecture & Design Plan

## 1. Overview

PhishGuard is a real-time phishing, Business Email Compromise (BEC), smishing, and malicious link detection system built around **Google Gemini Decisions API (`gemini-decision-1`)**—a non-autoregressive System 1 model that evaluates typed questions in a single prefill pass with calibrated probabilities and zero output tokens.

Key components:
1. **FastAPI Detection Service (`backend/`):** Message normalization, static URL deception checks, local format-preserving PII masking, free-tier rate limiting (150 RPM / 42,000 TPM), SQLite storage, and optional Gmail REST API OAuth (`format="raw"` RFC 2822 retrieval).
2. **Gmail Chrome Extension (`extension/`):** Manifest V3 extension featuring Shadow DOM UI with Dark/Light themes, auto-scan on email open, 700ms dwell-hover inbox scanning (skipping threads older than 60 days), persistent verdict caching synced with SQLite, and in-body flagged link highlighting.
3. **Web Dashboard (`dashboard/`):** Monochrome Vite + React + TypeScript console for interactive scanning (text, `.eml`, SMS, image/QR/PDF, and rubric vs. direct side-by-side comparison), scan history feedback, and benchmark visualization.
4. **Benchmark Suite (`benchmarks/`):** CLI runner comparing `gemini-decision-1` (`rubric` vs. `direct`) against a generative baseline (`gemini-3.5-flash-lite`) on detection quality, calibration, latency, and cost.

---

## 2. System Architecture

```text
+-------------------------------------------------------------------+
|                        Client Surfaces                            |
|                                                                   |
|  +---------------------------+   +-----------------------------+  |
|  | Gmail Chrome Extension    |   | Vite + React Web Dashboard  |  |
|  | (Manifest V3, TypeScript) |   | (Scanner, History,          |  |
|  | - Open-mail Shadow banner |   |  Benchmark Comparison)      |  |
|  | - 700ms inbox hover + btn |   +--------------+--------------+  |
|  +-------------+-------------+                  |                 |
+----------------|--------------------------------|-----------------+
                 | HTTP / JSON                    | HTTP / JSON / Multipart
                 v                                v
+-------------------------------------------------------------------+
|                   FastAPI Backend (Python)                        |
|                                                                   |
|  +--------------------+   +------------------------------------+  |
|  | Ingestion & Parse  |-->| Format-Preserving PII Masker       |  |
|  | - Text / SMS / DOM |   | - Masks emails, phones, names, IDs |  |
|  | - Raw .eml / Gmail |   | - Preserves domains, URLs & auth   |  |
|  | - Image / PDF (raw)|   +------------------+-----------------+  |
|  +--------------------+                      |                    |
|                                              v                    |
|  +-------------------------------------------------------------+  |
|  | Single-Pass System 1 Engine + Sliding-Window Rate Guard     |  |
|  | - GeminiDecisionProvider (google-genai v1beta)              |  |
|  | - Verdict policy: Safe / Suspicious / Malicious             |  |
|  +-------------------------------------------------------------+  |
|                                                                   |
|  +-------------------------------------------------------------+  |
|  | SQLite Store (Scans, Thread Lookup, OAuth Tokens, Benchmarks) |
|  +-------------------------------------------------------------+  |
+-------------------------------------------------------------------+
```

---

## 3. Threat Taxonomy & Verdict Policy

### 3.1 Threat Categories (`choice`)
- `benign`: Legitimate personal, business, or expected transactional message.
- `credential_phishing`: Login harvesting, fake security alerts, or brand impersonation.
- `bec_fraud`: Business Email Compromise, executive impersonation, or fraudulent wire/invoice requests.
- `malicious_payload`: Dangerous attachment lures, exploit links, or QR code (quishing) traps.
- `smishing`: SMS scams (delivery/customs fees, banking/OTP traps, prize lures).
- `spam`: Unsolicited bulk marketing or graymail without theft intent.

### 3.2 Three-Tier Action Verdict (`Safe` / `Suspicious` / `Malicious`)
Mapped in [scanner.py](backend/app/services/scanner.py) from `is_malicious_prob`, `risk_level` (`0..4`), and `threat_category`:
- **`Malicious`**: `is_malicious_prob >= 0.70` or `risk_score >= 2.85` (excluding low-probability bulk spam).
- **`Suspicious`**: `is_malicious_prob >= 0.35`, `risk_score >= 2.15`, or non-benign/non-spam category with `is_malicious_prob >= 0.25`.
- **`Safe`**: Benign and low-risk marketing/newsletter traffic below those thresholds.

### 3.3 Single-Pass Question Modes
- **Direct Mode (3 questions):** `is_malicious` (`noul`), `threat_category` (`choice`), `risk_level` (`score`, `0–4`).
- **Rubric Mode (9 questions, default):** Core 3 questions plus 6 orthogonal `noul` checks (`signal_artificial_urgency`, `signal_credential_request`, `signal_impersonation`, `signal_financial_lure`, `signal_suspicious_links`, `signal_payload_or_qr`) evaluated in the same single API request with 0 output tokens.

---

## 4. Parsing, Static URL Checks & Privacy

- **`.eml` & Gmail REST API (`eml_parser.py`, `gmail_oauth.py`):** Extracts `From`, `Reply-To`, `Return-Path`, `Authentication-Results` (`SPF`, `DKIM`, `DMARC`), attachment metadata (never executed), and cleaned HTML/plain bodies.
- **Static URL Deception (`url_utils.py`):** Flags `is_shortener`, `is_ip_literal`, `display_text_mismatch`, `is_punycode` (`xn--`), `has_userinfo_at` (`@` spoofing), `has_unusual_port`, `has_brand_subdomain`, and HTML `is_form_action` / `data:text/html` traps with zero external link-fetching.
- **Format-Preserving PII Masking (`pii_masker.py`):** Masks personal email local-parts, phone numbers, numeric/hex IDs, and greeting names locally while keeping domains and URLs intact.

---

## 5. Rate Guard & Persistence

- **Free-Tier Rate Guard (`rate_limiter.py`, `background.ts`):** Rolling 60-second window capped at `150` RPM and `42,000` TPM (with margin below Gemini free tier `200` RPM / `50,000` TPM) plus max `2` concurrent inbox hover scans.
- **SQLite (`data/phishguard.db`):** Stores `scans` (indexed by `thread_key`), `oauth_tokens`, `benchmark_runs`, and `benchmark_items`.
