"""FastAPI application entrypoint for PhishGuard."""

import base64
from contextlib import asynccontextmanager
from typing import Annotated

from fastapi import FastAPI, File, Form, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, RedirectResponse
import httpx

from app.config import Settings, get_settings
from app.db import PhishGuardDB
from app.parsers.eml_parser import parse_eml_bytes
from app.parsers.sms_parser import parse_text_message
from app.schemas import (
    Channel,
    DemoGmailSendRequest,
    DemoGmailSendResponse,
    FeedbackRequest,
    GmailMoveInboxRequest,
    GmailMoveInboxResponse,
    GmailScanRequest,
    HistoryItem,
    HistoryLookupRequest,
    MediaPart,
    MessageEnvelope,
    ProviderName,
    QuestionMode,
    ScanResponse,
    ScanTextRequest,
)
from app.services.gmail_oauth import (
    GmailModifyPermissionError,
    GmailNotConnectedError,
    GmailOAuthService,
    GmailSendPermissionError,
)
from app.services.rate_limiter import RateLimitExceededError
from app.services.scanner import ScannerService

DEMO_GMAIL_PRESETS: dict[str, dict[str, str]] = {
    "phishing": {
        "subject": "Urgent: Action required to keep your Microsoft 365 access",
        "sender_display": "IT Security Desk",
        "body_text": (
            "Dear John Doe, your corporate password expires in 2 hours. "
            "Confirm your credentials and MFA code at https://bit.ly/3m365verify "
            "to avoid mailbox suspension."
        ),
    },
    "bec": {
        "subject": "Re: Confidential Vendor Wire - Today",
        "sender_display": "Alex Mercer (CEO)",
        "body_text": (
            "Are you at your desk? I am tied up in board meetings. "
            "Please wire $24,500 to our new legal counsel account today and reply once initiated—do not call."
        ),
    },
    "spam": {
        "subject": "Claim your $500 VIP Partner Reward Voucher before midnight",
        "sender_display": "Rewards Desk",
        "body_text": (
            "Congratulations! Your email was selected for an exclusive $500 partner gift card. "
            "Tap https://promo-claim-center.info/redeem within 30 minutes to claim your prize or forfeit eligibility."
        ),
    },
    "benign": {
        "subject": "Sprint 14 Release Notes & Retrospective",
        "sender_display": "Priya Nair",
        "body_text": (
            "Hi team, thanks for wrapping up the API latency benchmarks today. "
            "Retrospective is on Thursday at 10 AM in Room 3B. No action needed beforehand."
        ),
    },
}

ALLOWED_MULTIMODAL_MIME = {
    "image/png",
    "image/jpeg",
    "image/webp",
    "image/gif",
    "image/bmp",
    "image/tiff",
    "application/pdf",
}

MAX_UPLOAD_BYTES = 15 * 1024 * 1024


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application."""
    settings = settings_override or get_settings()
    db = PhishGuardDB(settings.phishguard_db_path)
    scanner = ScannerService(settings=settings, db=db)
    gmail_oauth = GmailOAuthService(settings=settings, db=db)

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        await db.init()
        yield

    app = FastAPI(
        title="PhishGuard API",
        version="0.1.0",
        description="System 1 phishing, smishing, and malicious content detection API.",
        lifespan=lifespan,
    )

    app.state.settings = settings
    app.state.db = db
    app.state.scanner = scanner
    app.state.gmail_oauth = gmail_oauth

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[o for o in settings.cors_origin_list if "*" not in o],
        allow_origin_regex=r"^chrome-extension://.*$|^http://localhost:\d+$|^http://127\.0\.0\.1:\d+$",
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    @app.get("/api/health")
    async def health() -> dict[str, object]:
        return {
            "status": "ok",
            "providers": scanner.provider_status(),
            "gmail_oauth": await gmail_oauth.get_status(),
            "rate_limit": await scanner.rate_limiter.status(),
            "default_mask_pii": settings.phishguard_default_mask_pii,
        }

    @app.get("/api/auth/google/status")
    async def google_auth_status() -> dict[str, object]:
        return await gmail_oauth.get_status()

    @app.get("/api/auth/google/login")
    async def google_auth_login() -> RedirectResponse:
        if not gmail_oauth.is_configured():
            raise HTTPException(
                status_code=503,
                detail="GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are not configured in .env.",
            )
        return RedirectResponse(url=gmail_oauth.build_auth_url())

    @app.get("/api/auth/google/callback")
    async def google_auth_callback(code: str | None = None, error: str | None = None) -> HTMLResponse:
        if error:
            return HTMLResponse(
                f"<html><body><h3>Google OAuth declined: {error}</h3></body></html>",
                status_code=400,
            )
        if not code:
            raise HTTPException(status_code=400, detail="Missing OAuth authorization code.")
        info = await gmail_oauth.exchange_code(code)
        email = info.get("email") or "your Gmail account"
        return HTMLResponse(
            f"<html><body style='font-family:sans-serif;padding:24px;'>"
            f"<h3>PhishGuard connected to {email}</h3>"
            f"<p>Gmail REST API scanning and demo email sending are now active. You may close this tab.</p>"
            f"</body></html>"
        )

    @app.post("/api/auth/google/disconnect")
    async def google_auth_disconnect() -> dict[str, object]:
        await gmail_oauth.disconnect()
        return {"connected": False}

    @app.post("/api/demo/send-gmail", response_model=DemoGmailSendResponse)
    async def send_demo_gmail(req: DemoGmailSendRequest) -> DemoGmailSendResponse:
        preset_data = DEMO_GMAIL_PRESETS.get(req.preset) if req.preset else None
        if req.preset and preset_data is None:
            raise HTTPException(
                status_code=400,
                detail=f"Unknown demo preset '{req.preset}'. Allowed: {', '.join(sorted(DEMO_GMAIL_PRESETS))}",
            )

        subject = (req.subject or (preset_data["subject"] if preset_data else "")).strip()
        body_text = (req.body_text or (preset_data["body_text"] if preset_data else "")).strip()
        sender_display = req.sender_display or (
            preset_data["sender_display"] if preset_data else None
        )
        if not subject or not body_text:
            raise HTTPException(
                status_code=400,
                detail="Subject and body_text (or a valid preset) are required.",
            )

        try:
            result = await gmail_oauth.send_email(
                subject=subject,
                body_text=body_text,
                to_email=req.to_email,
                sender_display=sender_display,
            )
        except GmailNotConnectedError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except GmailSendPermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Gmail API error: {exc}") from exc

        return DemoGmailSendResponse(**result)

    @app.post("/api/scan", response_model=ScanResponse)
    async def scan_text(req: ScanTextRequest) -> ScanResponse:
        envelope = parse_text_message(
            channel=req.channel,
            body_text=req.body_text,
            subject=req.subject,
            sender_display=req.sender_display,
            sender_address=req.sender_address,
            links=req.links,
            link_items=[(item.href, item.text) for item in req.link_items],
            attachments=req.attachments,
        )
        return await _run_scan(
            scanner,
            envelope,
            req.provider,
            req.mode,
            req.mask_pii,
            thread_key=req.thread_key,
            spam_triage=req.spam_triage,
        )

    @app.post("/api/scan/gmail", response_model=ScanResponse)
    async def scan_gmail_message(req: GmailScanRequest) -> ScanResponse:
        try:
            raw_bytes, resolved_msg_id = await gmail_oauth.fetch_raw_eml(
                message_id=req.message_id,
                thread_id=req.thread_id,
                max_age_days=req.max_age_days,
            )
        except GmailNotConnectedError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Gmail API error: {exc}") from exc

        envelope = parse_eml_bytes(raw_bytes)
        tkey = req.thread_key or req.thread_id or resolved_msg_id
        return await _run_scan(
            scanner,
            envelope,
            ProviderName.GEMINI_DECISION,
            req.mode,
            req.mask_pii,
            thread_key=tkey,
            spam_triage=req.spam_triage,
        )

    @app.post("/api/gmail/move-to-inbox", response_model=GmailMoveInboxResponse)
    async def move_gmail_to_inbox(req: GmailMoveInboxRequest) -> GmailMoveInboxResponse:
        try:
            result = await gmail_oauth.move_to_inbox(
                thread_id=req.thread_id,
                message_id=req.message_id,
            )
        except GmailNotConnectedError as exc:
            raise HTTPException(status_code=401, detail=str(exc)) from exc
        except GmailModifyPermissionError as exc:
            raise HTTPException(status_code=403, detail=str(exc)) from exc
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            raise HTTPException(status_code=502, detail=f"Gmail API error: {exc}") from exc

        return GmailMoveInboxResponse(**result)

    @app.post("/api/scan/eml", response_model=ScanResponse)
    async def scan_eml(
        file: Annotated[UploadFile, File(...)],
        provider: Annotated[ProviderName, Form()] = ProviderName.GEMINI_DECISION,
        mode: Annotated[QuestionMode, Form()] = QuestionMode.RUBRIC,
        mask_pii: Annotated[bool | None, Form()] = None,
    ) -> ScanResponse:
        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded .eml file is empty.")
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded .eml file exceeds 15 MB limit.")
        envelope = parse_eml_bytes(raw_bytes)
        return await _run_scan(scanner, envelope, provider, mode, mask_pii)

    @app.post("/api/scan/multimodal", response_model=ScanResponse)
    async def scan_multimodal(
        file: Annotated[UploadFile, File(...)],
        context_text: Annotated[str, Form()] = "",
        mode: Annotated[QuestionMode, Form()] = QuestionMode.RUBRIC,
        mask_pii: Annotated[bool | None, Form()] = None,
    ) -> ScanResponse:
        raw_bytes = await file.read()
        if not raw_bytes:
            raise HTTPException(status_code=400, detail="Uploaded file is empty.")
        if len(raw_bytes) > MAX_UPLOAD_BYTES:
            raise HTTPException(status_code=413, detail="Uploaded file exceeds 15 MB limit.")

        mime_type = (file.content_type or "").split(";")[0].strip().lower()
        if mime_type not in ALLOWED_MULTIMODAL_MIME:
            raise HTTPException(
                status_code=400,
                detail=f"Unsupported MIME type '{mime_type}'. Allowed: {', '.join(sorted(ALLOWED_MULTIMODAL_MIME))}",
            )

        encoded = base64.b64encode(raw_bytes).decode("ascii")
        envelope = MessageEnvelope(
            channel=Channel.MULTIMODAL,
            body_text=context_text.strip() or f"Evaluate uploaded multimodal artifact ({file.filename or mime_type}) for phishing, quishing QR codes, or malicious lures.",
            media_parts=[
                MediaPart(
                    mime_type=mime_type,
                    data_base64=encoded,
                    filename=file.filename,
                )
            ],
        )
        return await _run_scan(
            scanner,
            envelope,
            ProviderName.GEMINI_DECISION,
            mode,
            mask_pii,
        )

    @app.get("/api/history", response_model=list[HistoryItem])
    async def get_history(limit: int = 50) -> list[HistoryItem]:
        clamped = max(1, min(limit, 200))
        return await db.list_scans(limit=clamped)

    @app.post("/api/history/lookup")
    async def lookup_history(req: HistoryLookupRequest) -> dict[str, object]:
        matches = await db.lookup_by_thread_keys(req.thread_keys)
        return {"verdicts": matches}

    @app.patch("/api/history/{scan_id}/feedback")
    async def submit_feedback(scan_id: str, req: FeedbackRequest) -> dict[str, object]:
        updated = await db.update_feedback(scan_id, req.feedback)
        if not updated:
            raise HTTPException(status_code=404, detail="Scan ID not found.")
        return {"scan_id": scan_id, "feedback": req.feedback}

    @app.get("/api/benchmarks")
    async def list_benchmarks(limit: int = 20) -> list[dict[str, object]]:
        return await db.list_benchmark_runs(limit=max(1, min(limit, 100)))

    @app.get("/api/benchmarks/{run_id}")
    async def get_benchmark(run_id: str) -> dict[str, object]:
        run = await db.get_benchmark_run(run_id)
        if run is None:
            raise HTTPException(status_code=404, detail="Benchmark run not found.")
        return run

    return app


async def _run_scan(
    scanner: ScannerService,
    envelope: MessageEnvelope,
    provider: ProviderName,
    mode: QuestionMode,
    mask_pii: bool | None,
    thread_key: str | None = None,
    spam_triage: bool = False,
) -> ScanResponse:
    try:
        return await scanner.scan(
            envelope,
            provider_name=provider,
            mode=mode,
            mask_pii=mask_pii,
            thread_key=thread_key,
            spam_triage=spam_triage,
        )
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=429,
            detail=str(exc),
            headers={"Retry-After": str(int(exc.retry_after_sec))},
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc


app = create_app()
