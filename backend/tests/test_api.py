"""API and verdict integration tests using mocked System 1 providers."""

from urllib.parse import unquote_plus
from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from app.services.gmail_oauth import (
    FetchedGmailMessage,
    GMAIL_MODIFY_SCOPE,
    GMAIL_SEND_SCOPE,
    GmailModifyPermissionError,
    GmailSendPermissionError,
    _normalize_gmail_id,
)
from app.services.rate_limiter import RateLimitExceededError, SlidingWindowRateLimiter
from app.services.scanner import derive_verdict
from app.schemas import (
    MessageEnvelope,
    ProviderDecisionResult,
    ProviderName,
    QuestionMode,
    SignalResult,
    SpamTriageCategory,
    SpamTriageResult,
    ThreatCategory,
    Verdict,
)


class FakeProvider:
    def __init__(
        self,
        name: ProviderName,
        supports_multimodal: bool,
        prob: float,
        category: ThreatCategory,
        score: float,
        triage: SpamTriageResult | None = None,
    ) -> None:
        self.name = name
        self.supports_multimodal = supports_multimodal
        self._prob = prob
        self._category = category
        self._score = score
        self._triage = triage

    def is_configured(self) -> bool:
        return True

    async def evaluate(
        self,
        envelope: MessageEnvelope,
        mode: QuestionMode = QuestionMode.RUBRIC,
        spam_triage: bool = False,
    ) -> ProviderDecisionResult:
        signals = []
        if mode == QuestionMode.RUBRIC:
            signals = [
                SignalResult(
                    key="signal_artificial_urgency",
                    label="Artificial Urgency / Pressure",
                    probability=0.92,
                    triggered=True,
                ),
                SignalResult(
                    key="signal_credential_request",
                    label="Credential / OTP Harvesting",
                    probability=0.88,
                    triggered=True,
                ),
            ]
        return ProviderDecisionResult(
            provider=self.name,
            model=f"fake-{self.name.value}",
            mode=mode,
            is_malicious_prob=self._prob,
            threat_category=self._category,
            category_probabilities={self._category.value: 0.9, "benign": 0.1},
            risk_score=self._score,
            confidence=max(self._prob, 1.0 - self._prob),
            signals=signals,
            latency_ms=145.0,
            input_tokens=200,
            output_tokens=0,
            estimated_cost_usd=0.00002,
            spam_triage=self._triage if spam_triage else None,
        )


def test_scan_history_feedback_and_multimodal(tmp_path):
    settings = Settings(
        gemini_api_key="dummy",
        phishguard_db_path=str(tmp_path / "test.db"),
    )
    app = create_app(settings_override=settings)
    app.state.scanner.providers = {
        ProviderName.GEMINI_DECISION: FakeProvider(
            ProviderName.GEMINI_DECISION, True, 0.94, ThreatCategory.CREDENTIAL_PHISHING, 3.7
        ),
    }

    with TestClient(app) as client:
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["status"] == "ok"

        scan_resp = client.post(
            "/api/scan",
            json={
                "channel": "sms",
                "body_text": "Dear Jane Doe, verify your bank OTP at http://bit.ly/fake",
                "thread_key": "thread-abc-123",
                "provider": "gemini_decision",
                "mode": "rubric",
            },
        )
        assert scan_resp.status_code == 200
        data = scan_resp.json()
        assert data["verdict"] == "Malicious"
        assert data["threat_category"] == "credential_phishing"
        assert data["redaction_summary"]["names_masked"] == 1
        assert len(data["signals"]) == 2
        scan_id = data["scan_id"]

        lookup = client.post("/api/history/lookup", json={"thread_keys": ["thread-abc-123", "missing"]})
        assert lookup.status_code == 200
        verdicts = lookup.json()["verdicts"]
        assert "thread-abc-123" in verdicts
        assert verdicts["thread-abc-123"]["verdict"] == "Malicious"
        assert "missing" not in verdicts

        gmail_unauth = client.post("/api/scan/gmail", json={"thread_id": "thread-abc-123"})
        assert gmail_unauth.status_code == 401

        direct_resp = client.post(
            "/api/scan",
            json={
                "channel": "email_text",
                "body_text": "Hey team, attached are the notes from yesterday's standup.",
                "provider": "gemini_decision",
                "mode": "direct",
            },
        )
        assert direct_resp.status_code == 200
        assert direct_resp.json()["mode"] == "direct"
        assert direct_resp.json()["signals"] == []

        mm_resp = client.post(
            "/api/scan/multimodal",
            files={"file": ("qr.png", b"\x89PNG\r\n\x1a\nfake", "image/png")},
            data={"context_text": "Scan QR to confirm payroll."},
        )
        assert mm_resp.status_code == 200
        assert mm_resp.json()["provider"] == "gemini_decision"

        hist = client.get("/api/history")
        assert hist.status_code == 200
        assert len(hist.json()) == 3

        fb = client.patch(f"/api/history/{scan_id}/feedback", json={"feedback": "correct"})
        assert fb.status_code == 200
        assert fb.json()["feedback"] == "correct"


def test_derive_verdict_avoids_benign_marketing_false_positives():
    settings = Settings()

    benign_with_links = ProviderDecisionResult(
        provider=ProviderName.GEMINI_DECISION,
        model="gemini-decision-1",
        mode=QuestionMode.RUBRIC,
        is_malicious_prob=0.21,
        threat_category=ThreatCategory.BENIGN,
        category_probabilities={"benign": 0.79},
        risk_score=1.85,
        confidence=0.79,
        signals=[],
        latency_ms=180.0,
    )
    assert derive_verdict(benign_with_links, settings) == Verdict.SAFE

    spam_newsletter = ProviderDecisionResult(
        provider=ProviderName.GEMINI_DECISION,
        model="gemini-decision-1",
        mode=QuestionMode.RUBRIC,
        is_malicious_prob=0.14,
        threat_category=ThreatCategory.SPAM,
        category_probabilities={"spam": 0.86},
        risk_score=1.55,
        confidence=0.86,
        signals=[],
        latency_ms=180.0,
    )
    assert derive_verdict(spam_newsletter, settings) == Verdict.SAFE

    borderline_phish = ProviderDecisionResult(
        provider=ProviderName.GEMINI_DECISION,
        model="gemini-decision-1",
        mode=QuestionMode.RUBRIC,
        is_malicious_prob=0.45,
        threat_category=ThreatCategory.CREDENTIAL_PHISHING,
        category_probabilities={"credential_phishing": 0.55},
        risk_score=2.25,
        confidence=0.55,
        signals=[],
        latency_ms=180.0,
    )
    assert derive_verdict(borderline_phish, settings) == Verdict.SUSPICIOUS


async def test_sliding_window_rate_limiter_enforces_rpm_and_tpm():
    limiter = SlidingWindowRateLimiter(max_rpm=2, max_tpm=1500)
    await limiter.acquire(estimated_tokens=800)
    await limiter.acquire(estimated_tokens=600)
    try:
        await limiter.acquire(estimated_tokens=100)
        assert False, "Expected RPM rate limit"
    except RateLimitExceededError as exc:
        assert exc.retry_after_sec >= 1.0

    tpm_limiter = SlidingWindowRateLimiter(max_rpm=10, max_tpm=1000)
    await tpm_limiter.acquire(estimated_tokens=700)
    try:
        await tpm_limiter.acquire(estimated_tokens=400)
        assert False, "Expected TPM rate limit"
    except RateLimitExceededError as exc:
        assert "TPM" in str(exc)


def test_normalize_gmail_id_preserves_hex_and_converts_decimal():
    assert _normalize_gmail_id("ff00425c9e03a6a8", "msg-f") == "ff00425c9e03a6a8"
    assert _normalize_gmail_id("ae8dbcad3cd4ea3b", "thread-f") == "ae8dbcad3cd4ea3b"
    assert _normalize_gmail_id("#msg-f:255", "msg-f") == "ff"
    assert _normalize_gmail_id("#thread-f:4096", "thread-f") == "1000"
    assert _normalize_gmail_id("sub_abc123", "thread-f") is None


def test_demo_send_gmail_endpoint_and_oauth_scope(tmp_path):
    settings = Settings(
        gemini_api_key="dummy",
        google_client_id="cid",
        google_client_secret="csec",
        phishguard_db_path=str(tmp_path / "demo.db"),
    )
    app = create_app(settings_override=settings)
    assert GMAIL_SEND_SCOPE in unquote_plus(app.state.gmail_oauth.build_auth_url())

    with TestClient(app) as client:
        unauth = client.post("/api/demo/send-gmail", json={"preset": "phishing"})
        assert unauth.status_code == 401

        bad_preset = client.post("/api/demo/send-gmail", json={"preset": "unknown"})
        assert bad_preset.status_code == 400

        async def fake_send_forbidden(**_kwargs):
            raise GmailSendPermissionError("Missing gmail.send scope")

        app.state.gmail_oauth.send_email = fake_send_forbidden
        forbidden = client.post("/api/demo/send-gmail", json={"preset": "spam"})
        assert forbidden.status_code == 403

        async def fake_send_ok(**kwargs):
            return {
                "sent": True,
                "message_id": "msg-demo-1",
                "thread_id": "thread-demo-1",
                "to": kwargs.get("to_email") or "demo@gmail.com",
                "subject": kwargs["subject"],
            }

        app.state.gmail_oauth.send_email = fake_send_ok
        ok = client.post("/api/demo/send-gmail", json={"preset": "phishing"})
        assert ok.status_code == 200
        body = ok.json()
        assert body["sent"] is True
        assert body["message_id"] == "msg-demo-1"
        assert "Microsoft 365" in body["subject"]


def test_spam_triage_and_move_to_inbox_endpoint(tmp_path):
    settings = Settings(
        gemini_api_key="dummy",
        google_client_id="cid",
        google_client_secret="csec",
        phishguard_db_path=str(tmp_path / "triage.db"),
    )
    app = create_app(settings_override=settings)
    assert GMAIL_MODIFY_SCOPE in unquote_plus(app.state.gmail_oauth.build_auth_url())

    app.state.scanner.providers = {
        ProviderName.GEMINI_DECISION: FakeProvider(
            ProviderName.GEMINI_DECISION,
            True,
            0.05,
            ThreatCategory.BENIGN,
            0.4,
            triage=SpamTriageResult(
                category=SpamTriageCategory.GENUINE_OTP_OR_SECURITY,
                confidence=0.92,
                probabilities={"genuine_otp_or_security": 0.92},
            ),
        ),
    }

    with TestClient(app) as client:
        scan_resp = client.post(
            "/api/scan",
            json={
                "channel": "email_text",
                "subject": "Your login verification code is 492811",
                "body_text": "Use code 492811 to sign in to your account.",
                "spam_triage": True,
            },
        )
        assert scan_resp.status_code == 200
        data = scan_resp.json()
        assert data["verdict"] == "Safe"
        assert data["spam_triage"]["category"] == "genuine_otp_or_security"
        assert data["spam_triage"]["recommend_inbox_recovery"] is True

        unauth = client.post("/api/gmail/move-to-inbox", json={"thread_id": "abc123"})
        assert unauth.status_code == 401

        async def fake_move_forbidden(**_kwargs):
            raise GmailModifyPermissionError("Missing gmail.modify scope")

        app.state.gmail_oauth.move_to_inbox = fake_move_forbidden
        forbidden = client.post("/api/gmail/move-to-inbox", json={"thread_id": "abc123"})
        assert forbidden.status_code == 403

        async def fake_move_ok(**kwargs):
            return {
                "moved": True,
                "thread_id": kwargs.get("thread_id") or "",
                "message_id": "",
                "label_ids": ["INBOX"],
            }

        app.state.gmail_oauth.move_to_inbox = fake_move_ok
        moved = client.post("/api/gmail/move-to-inbox", json={"thread_id": "abc123"})
        assert moved.status_code == 200
        assert moved.json()["moved"] is True
        assert moved.json()["label_ids"] == ["INBOX"]

        declined = client.get("/api/auth/google/callback?error=<script>alert(1)</script>")
        assert declined.status_code == 400
        assert "<script>" not in declined.text
        assert "&lt;script&gt;" in declined.text


def test_gmail_label_based_spam_detection_and_db_persistence(tmp_path):
    settings = Settings(
        gemini_api_key="dummy",
        google_client_id="cid",
        google_client_secret="csec",
        phishguard_db_path=str(tmp_path / "spam_persist.db"),
    )
    app = create_app(settings_override=settings)
    app.state.scanner.providers = {
        ProviderName.GEMINI_DECISION: FakeProvider(
            ProviderName.GEMINI_DECISION,
            True,
            0.04,
            ThreatCategory.BENIGN,
            0.35,
            triage=SpamTriageResult(
                category=SpamTriageCategory.GENUINE_OTP_OR_SECURITY,
                confidence=0.95,
                probabilities={"genuine_otp_or_security": 0.95},
            ),
        ),
    }

    async def fake_fetch_raw_eml(**_kwargs):
        raw = (
            b"From: Auth <no-reply@example.com>\r\n"
            b"Subject: Your 6-digit OTP code is 123456\r\n"
            b"\r\n"
            b"Use 123456 to finish signing in.\r\n"
        )
        return FetchedGmailMessage(
            raw_bytes=raw,
            message_id="msg-spam-1",
            thread_id="thread-spam-1",
            label_ids=["SPAM", "UNREAD"],
        )

    async def fake_move_ok(**kwargs):
        return {
            "moved": True,
            "thread_id": kwargs.get("thread_id") or "thread-spam-1",
            "message_id": "",
            "label_ids": ["INBOX"],
        }

    app.state.gmail_oauth.fetch_raw_eml = fake_fetch_raw_eml
    app.state.gmail_oauth.move_to_inbox = fake_move_ok

    with TestClient(app) as client:
        # spam_triage is omitted/False on request, but Gmail labelIds=["SPAM"] triggers triage automatically
        scan = client.post("/api/scan/gmail", json={"thread_id": "thread-spam-1"})
        assert scan.status_code == 200
        scan_data = scan.json()
        assert scan_data["in_spam"] is True
        assert scan_data["moved_to_inbox"] is False
        assert scan_data["spam_triage"]["category"] == "genuine_otp_or_security"
        assert scan_data["spam_triage"]["recommend_inbox_recovery"] is True

        moved = client.post("/api/gmail/move-to-inbox", json={"thread_id": "thread-spam-1"})
        assert moved.status_code == 200

        lookup = client.post("/api/history/lookup", json={"thread_keys": ["thread-spam-1"]})
        assert lookup.status_code == 200
        cached = lookup.json()["verdicts"]["thread-spam-1"]
        assert cached["in_spam"] is True
        assert cached["moved_to_inbox"] is True
        assert cached["spam_triage"]["category"] == "genuine_otp_or_security"

        hist = client.get("/api/history")
        assert hist.status_code == 200
        item = hist.json()[0]
        assert item["in_spam"] is True
        assert item["moved_to_inbox"] is True
        assert item["spam_triage"]["recommend_inbox_recovery"] is True
