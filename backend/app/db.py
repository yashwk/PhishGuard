"""SQLite persistence layer for live scan history and benchmark runs."""

import json
from pathlib import Path
from typing import Any
import aiosqlite

from app.schemas import (
    HistoryItem,
    ProviderName,
    QuestionMode,
    SignalResult,
    SpamTriageResult,
    ThreatCategory,
    Verdict,
)


SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    channel TEXT NOT NULL,
    provider TEXT NOT NULL,
    model TEXT NOT NULL,
    mode TEXT NOT NULL,
    verdict TEXT NOT NULL,
    threat_category TEXT NOT NULL,
    is_malicious_prob REAL NOT NULL,
    risk_score REAL NOT NULL,
    confidence REAL NOT NULL,
    latency_ms REAL NOT NULL,
    input_tokens INTEGER NOT NULL,
    output_tokens INTEGER NOT NULL,
    estimated_cost_usd REAL NOT NULL,
    signals_json TEXT NOT NULL,
    redaction_summary_json TEXT NOT NULL,
    masked_preview TEXT NOT NULL,
    user_feedback TEXT,
    thread_key TEXT,
    in_spam INTEGER NOT NULL DEFAULT 0,
    spam_triage_json TEXT,
    moved_to_inbox INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS oauth_tokens (
    provider TEXT PRIMARY KEY,
    email TEXT,
    access_token TEXT NOT NULL,
    refresh_token TEXT,
    expires_at TEXT
);

CREATE TABLE IF NOT EXISTS benchmark_runs (
    id TEXT PRIMARY KEY,
    name TEXT NOT NULL,
    created_at TEXT NOT NULL,
    dataset_name TEXT NOT NULL,
    sample_count INTEGER NOT NULL,
    config_json TEXT NOT NULL,
    summary_metrics_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS benchmark_items (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    sample_id TEXT NOT NULL,
    model_key TEXT NOT NULL,
    provider TEXT NOT NULL,
    mode TEXT NOT NULL,
    ground_truth_malicious INTEGER NOT NULL,
    ground_truth_category TEXT NOT NULL,
    predicted_malicious_prob REAL,
    predicted_verdict TEXT,
    predicted_category TEXT,
    risk_score REAL,
    confidence REAL,
    latency_ms REAL,
    input_tokens INTEGER DEFAULT 0,
    output_tokens INTEGER DEFAULT 0,
    estimated_cost_usd REAL DEFAULT 0.0,
    error TEXT,
    FOREIGN KEY (run_id) REFERENCES benchmark_runs(id)
);
"""


class PhishGuardDB:
    """Async SQLite repository for scans and benchmark evaluations."""

    def __init__(self, db_path: str) -> None:
        self.db_path = db_path

    async def init(self) -> None:
        Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        async with aiosqlite.connect(self.db_path) as db:
            await db.executescript(SCHEMA_SQL)
            cursor = await db.execute("PRAGMA table_info(scans)")
            cols = {row[1] for row in await cursor.fetchall()}
            if "thread_key" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN thread_key TEXT")
            if "in_spam" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN in_spam INTEGER NOT NULL DEFAULT 0")
            if "spam_triage_json" not in cols:
                await db.execute("ALTER TABLE scans ADD COLUMN spam_triage_json TEXT")
            if "moved_to_inbox" not in cols:
                await db.execute(
                    "ALTER TABLE scans ADD COLUMN moved_to_inbox INTEGER NOT NULL DEFAULT 0"
                )
            await db.execute(
                "CREATE INDEX IF NOT EXISTS idx_scans_thread_key ON scans(thread_key, created_at DESC)"
            )
            await db.commit()

    async def insert_scan(self, record: dict[str, Any]) -> None:
        triage_data = record.get("spam_triage")
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO scans (
                    id, created_at, channel, provider, model, mode, verdict,
                    threat_category, is_malicious_prob, risk_score, confidence,
                    latency_ms, input_tokens, output_tokens, estimated_cost_usd,
                    signals_json, redaction_summary_json, masked_preview, user_feedback,
                    thread_key, in_spam, spam_triage_json, moved_to_inbox
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?)
                """,
                (
                    record["scan_id"],
                    record["created_at"],
                    record["channel"],
                    record["provider"],
                    record["model"],
                    record["mode"],
                    record["verdict"],
                    record["threat_category"],
                    record["is_malicious_prob"],
                    record["risk_score"],
                    record["confidence"],
                    record["latency_ms"],
                    record["input_tokens"],
                    record["output_tokens"],
                    record["estimated_cost_usd"],
                    json.dumps(record["signals"]),
                    json.dumps(record["redaction_summary"]),
                    record["masked_preview"],
                    record.get("thread_key"),
                    1 if record.get("in_spam") else 0,
                    json.dumps(triage_data) if triage_data else None,
                    1 if record.get("moved_to_inbox") else 0,
                ),
            )
            await db.commit()

    async def lookup_by_thread_keys(self, thread_keys: list[str]) -> dict[str, dict[str, Any]]:
        cleaned = [k.strip() for k in thread_keys if k and k.strip()]
        if not cleaned:
            return {}
        placeholders = ",".join("?" for _ in cleaned)
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                f"""
                SELECT id, thread_key, verdict, threat_category, is_malicious_prob,
                       risk_score, confidence, latency_ms, mode, created_at,
                       in_spam, spam_triage_json, moved_to_inbox
                FROM scans
                WHERE thread_key IN ({placeholders})
                ORDER BY created_at DESC
                """,
                cleaned,
            )
            rows = await cursor.fetchall()

        out: dict[str, dict[str, Any]] = {}
        for row in rows:
            tk = row["thread_key"]
            if tk and tk not in out:
                triage_raw = row["spam_triage_json"]
                out[tk] = {
                    "scan_id": row["id"],
                    "verdict": row["verdict"],
                    "threat_category": row["threat_category"],
                    "is_malicious_prob": row["is_malicious_prob"],
                    "risk_score": row["risk_score"],
                    "confidence": row["confidence"],
                    "latency_ms": row["latency_ms"],
                    "mode": row["mode"],
                    "created_at": row["created_at"],
                    "in_spam": bool(row["in_spam"]),
                    "spam_triage": json.loads(triage_raw) if triage_raw else None,
                    "moved_to_inbox": bool(row["moved_to_inbox"]),
                }
        return out

    async def mark_moved_to_inbox(self, thread_key: str) -> bool:
        cleaned = thread_key.strip()
        if not cleaned:
            return False
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                "UPDATE scans SET moved_to_inbox = 1 WHERE thread_key = ?",
                (cleaned,),
            )
            await db.commit()
            return cursor.rowcount > 0

    async def save_oauth_token(
        self,
        *,
        provider: str,
        email: str | None,
        access_token: str,
        refresh_token: str | None,
        expires_at: str | None,
    ) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute(
                """
                INSERT INTO oauth_tokens (provider, email, access_token, refresh_token, expires_at)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(provider) DO UPDATE SET
                    email = COALESCE(excluded.email, oauth_tokens.email),
                    access_token = excluded.access_token,
                    refresh_token = COALESCE(excluded.refresh_token, oauth_tokens.refresh_token),
                    expires_at = excluded.expires_at
                """,
                (provider, email, access_token, refresh_token, expires_at),
            )
            await db.commit()

    async def get_oauth_token(self, provider: str) -> dict[str, str | None] | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                "SELECT provider, email, access_token, refresh_token, expires_at FROM oauth_tokens WHERE provider = ?",
                (provider,),
            )
            row = await cursor.fetchone()
            return dict(row) if row else None

    async def delete_oauth_token(self, provider: str) -> None:
        async with aiosqlite.connect(self.db_path) as db:
            await db.execute("DELETE FROM oauth_tokens WHERE provider = ?", (provider,))
            await db.commit()

    async def list_scans(self, limit: int = 50) -> list[HistoryItem]:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """
                SELECT id, created_at, channel, provider, model, mode, verdict,
                       threat_category, risk_score, confidence, latency_ms,
                       input_tokens, estimated_cost_usd, masked_preview,
                       user_feedback, signals_json, in_spam, spam_triage_json,
                       moved_to_inbox
                FROM scans
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()

        items: list[HistoryItem] = []
        for row in rows:
            signals_raw = json.loads(row["signals_json"] or "[]")
            triage_raw = row["spam_triage_json"]
            items.append(
                HistoryItem(
                    scan_id=row["id"],
                    created_at=row["created_at"],
                    channel=row["channel"],
                    provider=ProviderName(row["provider"]),
                    model=row["model"],
                    mode=QuestionMode(row["mode"]),
                    verdict=Verdict(row["verdict"]),
                    threat_category=ThreatCategory(row["threat_category"]),
                    risk_score=row["risk_score"],
                    confidence=row["confidence"],
                    latency_ms=row["latency_ms"],
                    input_tokens=row["input_tokens"],
                    estimated_cost_usd=row["estimated_cost_usd"],
                    masked_preview=row["masked_preview"],
                    user_feedback=row["user_feedback"],
                    signals=[SignalResult(**s) for s in signals_raw],
                    in_spam=bool(row["in_spam"]),
                    spam_triage=SpamTriageResult(**json.loads(triage_raw)) if triage_raw else None,
                    moved_to_inbox=bool(row["moved_to_inbox"]),
                )
            )
        return items

    async def update_feedback(self, scan_id: str, feedback: str) -> bool:
        async with aiosqlite.connect(self.db_path) as db:
            cursor = await db.execute(
                "UPDATE scans SET user_feedback = ? WHERE id = ?",
                (feedback, scan_id),
            )
            await db.commit()
            return cursor.rowcount > 0

    async def list_benchmark_runs(self, limit: int = 20) -> list[dict[str, Any]]:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """
                SELECT id, name, created_at, dataset_name, sample_count,
                       config_json, summary_metrics_json
                FROM benchmark_runs
                ORDER BY created_at DESC
                LIMIT ?
                """,
                (limit,),
            )
            rows = await cursor.fetchall()

        return [
            {
                "id": r["id"],
                "name": r["name"],
                "created_at": r["created_at"],
                "dataset_name": r["dataset_name"],
                "sample_count": r["sample_count"],
                "config": json.loads(r["config_json"]),
                "summary_metrics": json.loads(r["summary_metrics_json"]),
            }
            for r in rows
        ]

    async def get_benchmark_run(self, run_id: str) -> dict[str, Any] | None:
        async with aiosqlite.connect(self.db_path) as db:
            db.row_factory = aiosqlite.Row
            cursor = await db.execute(
                """
                SELECT id, name, created_at, dataset_name, sample_count,
                       config_json, summary_metrics_json
                FROM benchmark_runs
                WHERE id = ?
                """,
                (run_id,),
            )
            row = await cursor.fetchone()
            if row is None:
                return None
            return {
                "id": row["id"],
                "name": row["name"],
                "created_at": row["created_at"],
                "dataset_name": row["dataset_name"],
                "sample_count": row["sample_count"],
                "config": json.loads(row["config_json"]),
                "summary_metrics": json.loads(row["summary_metrics_json"]),
            }
