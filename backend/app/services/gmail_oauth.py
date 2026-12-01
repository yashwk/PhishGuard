"""Google OAuth 2.0 and Gmail REST API client for raw RFC 2822 retrieval and demo send."""

import base64
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from email.utils import formataddr
from urllib.parse import urlencode
import httpx

from app.config import Settings
from app.db import PhishGuardDB

GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
GMAIL_API_BASE = "https://gmail.googleapis.com/gmail/v1/users/me"
GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
GMAIL_SEND_SCOPE = "https://www.googleapis.com/auth/gmail.send"
GMAIL_MODIFY_SCOPE = "https://www.googleapis.com/auth/gmail.modify"


class GmailNotConnectedError(RuntimeError):
    """Raised when Gmail REST API is requested without an active OAuth session."""


class GmailPermissionError(RuntimeError):
    """Raised when Gmail OAuth token lacks a required permission scope."""


class GmailSendPermissionError(GmailPermissionError):
    """Raised when Gmail OAuth token does not include the gmail.send scope."""


class GmailModifyPermissionError(GmailPermissionError):
    """Raised when Gmail OAuth token does not include the gmail.modify scope."""


def _raise_for_gmail_error(
    res: httpx.Response,
    *,
    permission_error: GmailPermissionError | None = None,
) -> None:
    """Translate Gmail REST API 401/403 status codes into typed domain exceptions."""
    if res.status_code == 401:
        raise GmailNotConnectedError("Gmail OAuth unauthorized.")
    if res.status_code == 403 and permission_error is not None:
        raise permission_error
    res.raise_for_status()


@dataclass(frozen=True)
class FetchedGmailMessage:
    """Raw RFC 2822 message bytes plus Gmail metadata returned by messages.get."""

    raw_bytes: bytes
    message_id: str
    thread_id: str
    label_ids: list[str]


def _normalize_gmail_id(raw_id: str | None, prefix: str) -> str | None:
    """Normalize a Gmail hex ID or #<prefix>:<decimal> DOM token to a REST API hex ID."""
    val = (raw_id or "").strip()
    if not val or val.startswith(("sub_", "row_")):
        return None
    for p in (f"#{prefix}:", f"{prefix}:"):
        if val.startswith(p):
            dec = val[len(p) :].strip()
            return format(int(dec), "x") if dec.isdigit() else None
    return val


class GmailOAuthService:
    """Manages Google OAuth tokens and fetches raw MIME messages from Gmail REST API."""

    def __init__(self, settings: Settings, db: PhishGuardDB) -> None:
        self.settings = settings
        self.db = db

    def is_configured(self) -> bool:
        return bool(self.settings.google_client_id and self.settings.google_client_secret)

    def build_auth_url(self, state: str = "phishguard") -> str:
        if not self.is_configured():
            raise RuntimeError("GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET are not configured.")
        params = {
            "client_id": self.settings.google_client_id,
            "redirect_uri": self.settings.google_redirect_uri,
            "response_type": "code",
            "scope": f"{GMAIL_READONLY_SCOPE} {GMAIL_SEND_SCOPE} {GMAIL_MODIFY_SCOPE} openid email",
            "access_type": "offline",
            "prompt": "consent",
            "state": state,
        }
        return f"{GOOGLE_AUTH_URL}?{urlencode(params)}"

    async def exchange_code(self, code: str) -> dict[str, object]:
        if not self.is_configured():
            raise RuntimeError("Google OAuth client credentials are not configured.")

        async with httpx.AsyncClient(timeout=15.0) as client:
            token_res = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "code": code,
                    "client_id": self.settings.google_client_id,
                    "client_secret": self.settings.google_client_secret,
                    "redirect_uri": self.settings.google_redirect_uri,
                    "grant_type": "authorization_code",
                },
            )
            token_res.raise_for_status()
            token_data = token_res.json()

            access_token = token_data["access_token"]
            refresh_token = token_data.get("refresh_token")
            expires_in = int(token_data.get("expires_in", 3600))
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()

            profile_res = await client.get(
                f"{GMAIL_API_BASE}/profile",
                headers={"Authorization": f"Bearer {access_token}"},
            )
            email_addr = None
            if profile_res.status_code == 200:
                email_addr = profile_res.json().get("emailAddress")

        await self.db.save_oauth_token(
            provider="google",
            email=email_addr,
            access_token=access_token,
            refresh_token=refresh_token,
            expires_at=expires_at,
        )
        return {"connected": True, "email": email_addr}

    async def get_status(self) -> dict[str, object]:
        token = await self.db.get_oauth_token("google")
        return {
            "configured": self.is_configured(),
            "connected": bool(token and (token.get("access_token") or token.get("refresh_token"))),
            "email": token.get("email") if token else None,
        }

    async def disconnect(self) -> None:
        await self.db.delete_oauth_token("google")

    async def _get_valid_access_token(self) -> str:
        token = await self.db.get_oauth_token("google")
        if not token:
            raise GmailNotConnectedError("Gmail OAuth is not connected.")

        access_token = token.get("access_token") or ""
        refresh_token = token.get("refresh_token") or ""
        expires_at_str = token.get("expires_at") or ""

        is_expired = True
        if expires_at_str:
            try:
                exp = datetime.fromisoformat(expires_at_str)
                is_expired = datetime.now(timezone.utc) >= (exp - timedelta(seconds=60))
            except ValueError:
                is_expired = True

        if access_token and not is_expired:
            return access_token

        if not refresh_token or not self.is_configured():
            raise GmailNotConnectedError("Gmail OAuth token expired; please reconnect.")

        async with httpx.AsyncClient(timeout=15.0) as client:
            res = await client.post(
                GOOGLE_TOKEN_URL,
                data={
                    "client_id": self.settings.google_client_id,
                    "client_secret": self.settings.google_client_secret,
                    "refresh_token": refresh_token,
                    "grant_type": "refresh_token",
                },
            )
            if res.status_code != 200:
                raise GmailNotConnectedError("Failed to refresh Gmail OAuth token; please reconnect.")
            refreshed = res.json()

        new_access = refreshed["access_token"]
        expires_in = int(refreshed.get("expires_in", 3600))
        new_exp = (datetime.now(timezone.utc) + timedelta(seconds=expires_in)).isoformat()
        await self.db.save_oauth_token(
            provider="google",
            email=token.get("email"),
            access_token=new_access,
            refresh_token=refresh_token,
            expires_at=new_exp,
        )
        return new_access

    async def fetch_raw_eml(
        self,
        *,
        message_id: str | None = None,
        thread_id: str | None = None,
        max_age_days: int | None = None,
    ) -> FetchedGmailMessage:
        """Fetch raw RFC 2822 bytes and Gmail labels/IDs for a message or thread."""
        access_token = await self._get_valid_access_token()
        headers = {"Authorization": f"Bearer {access_token}"}
        clean_tid = _normalize_gmail_id(thread_id, "thread-f") if thread_id else None

        async with httpx.AsyncClient(timeout=20.0) as client:
            resolved_msg_id = _normalize_gmail_id(message_id, "msg-f")
            if not resolved_msg_id and thread_id:
                if not clean_tid:
                    raise ValueError("Valid Gmail message_id or thread_id is required.")
                t_res = await client.get(
                    f"{GMAIL_API_BASE}/threads/{clean_tid}",
                    params={"format": "minimal"},
                    headers=headers,
                )
                _raise_for_gmail_error(t_res)
                messages = t_res.json().get("messages") or []
                if not messages:
                    raise ValueError("Gmail thread contains no messages.")
                latest = messages[-1]
                resolved_msg_id = latest["id"]
                if max_age_days is not None and latest.get("internalDate"):
                    age_ms = datetime.now(timezone.utc).timestamp() * 1000.0 - float(
                        latest["internalDate"]
                    )
                    if age_ms > max_age_days * 86400.0 * 1000.0:
                        raise ValueError(f"Message is older than {max_age_days} days.")

            if not resolved_msg_id:
                raise ValueError("Either message_id or thread_id is required.")

            m_res = await client.get(
                f"{GMAIL_API_BASE}/messages/{resolved_msg_id}",
                params={"format": "raw"},
                headers=headers,
            )
            _raise_for_gmail_error(m_res)
            payload = m_res.json()

        raw_b64 = payload.get("raw")
        if not raw_b64:
            raise ValueError("Gmail message returned empty raw payload.")
        padded = raw_b64 + "=" * (-len(raw_b64) % 4)
        label_ids = [str(lbl) for lbl in (payload.get("labelIds") or [])]
        resolved_tid = str(payload.get("threadId") or clean_tid or "")
        return FetchedGmailMessage(
            raw_bytes=base64.urlsafe_b64decode(padded.encode("ascii")),
            message_id=resolved_msg_id,
            thread_id=resolved_tid,
            label_ids=label_ids,
        )

    async def send_email(
        self,
        *,
        subject: str,
        body_text: str,
        to_email: str | None = None,
        sender_display: str | None = None,
    ) -> dict[str, object]:
        """Send an email via Gmail REST API using the connected account."""
        clean_subject = subject.strip()
        clean_body = body_text.strip()
        if not clean_subject or not clean_body:
            raise ValueError("Subject and body_text are required.")

        access_token = await self._get_valid_access_token()
        headers = {"Authorization": f"Bearer {access_token}"}
        token_row = await self.db.get_oauth_token("google")
        connected_email = (token_row.get("email") if token_row else None) or ""

        async with httpx.AsyncClient(timeout=20.0) as client:
            if not connected_email:
                profile_res = await client.get(f"{GMAIL_API_BASE}/profile", headers=headers)
                _raise_for_gmail_error(profile_res)
                connected_email = profile_res.json().get("emailAddress") or ""

            target_email = (to_email or connected_email).strip()
            if not target_email:
                raise ValueError("Recipient email could not be determined.")

            msg = EmailMessage()
            msg["Subject"] = clean_subject
            msg["To"] = target_email
            if connected_email:
                msg["From"] = (
                    formataddr((sender_display.strip(), connected_email))
                    if sender_display and sender_display.strip()
                    else connected_email
                )
            msg.set_content(clean_body)

            raw_b64 = base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")
            res = await client.post(
                f"{GMAIL_API_BASE}/messages/send",
                json={"raw": raw_b64},
                headers=headers,
            )
            _raise_for_gmail_error(
                res,
                permission_error=GmailSendPermissionError(
                    "Gmail OAuth lacks send permission (gmail.send). Reconnect Gmail to grant send access."
                ),
            )
            data = res.json()

        return {
            "sent": True,
            "message_id": data.get("id", ""),
            "thread_id": data.get("threadId", ""),
            "to": target_email,
            "subject": clean_subject,
        }

    async def move_to_inbox(
        self,
        *,
        thread_id: str | None = None,
        message_id: str | None = None,
    ) -> dict[str, object]:
        """Remove SPAM label and add INBOX label for a false-positive Spam thread/message."""
        clean_tid = _normalize_gmail_id(thread_id, "thread-f")
        clean_mid = _normalize_gmail_id(message_id, "msg-f")
        if not clean_tid and not clean_mid:
            raise ValueError("A valid Gmail thread_id or message_id is required to move to Inbox.")

        access_token = await self._get_valid_access_token()
        headers = {"Authorization": f"Bearer {access_token}"}
        body = {"addLabelIds": ["INBOX"], "removeLabelIds": ["SPAM"]}

        endpoint = (
            f"{GMAIL_API_BASE}/threads/{clean_tid}/modify"
            if clean_tid
            else f"{GMAIL_API_BASE}/messages/{clean_mid}/modify"
        )

        async with httpx.AsyncClient(timeout=20.0) as client:
            res = await client.post(endpoint, json=body, headers=headers)
            _raise_for_gmail_error(
                res,
                permission_error=GmailModifyPermissionError(
                    "Gmail OAuth lacks modify permission (gmail.modify). Reconnect Gmail to move messages out of Spam."
                ),
            )
            data = res.json()

        labels: list[str] = []
        if clean_tid:
            msgs = data.get("messages") or []
            if msgs:
                labels = list(msgs[-1].get("labelIds") or [])
        else:
            labels = list(data.get("labelIds") or [])

        return {
            "moved": True,
            "thread_id": clean_tid or data.get("threadId", ""),
            "message_id": clean_mid or "",
            "label_ids": labels,
        }
