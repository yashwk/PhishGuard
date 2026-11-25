"""Raw .eml / MIME email parser."""

import email
from email import policy
from email.message import EmailMessage
from email.utils import parseaddr
import re

from app.schemas import AttachmentMeta, AuthSignals, Channel, ExtractedURL, MessageEnvelope
from app.parsers.url_utils import extract_urls_from_text, parse_html_to_text_and_urls

AUTH_TOKEN_RE = {
    "spf": re.compile(r"\bspf=(pass|fail|softfail|neutral|none|temperror|permerror)\b", re.I),
    "dkim": re.compile(r"\bdkim=(pass|fail|neutral|none|temperror|permerror)\b", re.I),
    "dmarc": re.compile(r"\bdmarc=(pass|fail|bestguesspass|none)\b", re.I),
}


def _extract_domain(addr: str) -> str | None:
    if "@" not in addr:
        return None
    return addr.rsplit("@", 1)[-1].strip().lower() or None


def _parse_auth_signals(msg: EmailMessage, sender_domain: str | None) -> AuthSignals:
    auth_header = " ".join(msg.get_all("Authentication-Results", []) + msg.get_all("Received-SPF", []))
    spf = AUTH_TOKEN_RE["spf"].search(auth_header)
    dkim = AUTH_TOKEN_RE["dkim"].search(auth_header)
    dmarc = AUTH_TOKEN_RE["dmarc"].search(auth_header)

    _, reply_to_addr = parseaddr(msg.get("Reply-To", ""))
    _, return_path_addr = parseaddr(msg.get("Return-Path", ""))
    reply_domain = _extract_domain(reply_to_addr) if reply_to_addr else None
    return_domain = _extract_domain(return_path_addr) if return_path_addr else None

    return AuthSignals(
        spf=spf.group(1).lower() if spf else None,
        dkim=dkim.group(1).lower() if dkim else None,
        dmarc=dmarc.group(1).lower() if dmarc else None,
        reply_to_mismatch=bool(sender_domain and reply_domain and sender_domain != reply_domain),
        return_path_mismatch=bool(sender_domain and return_domain and sender_domain != return_domain),
    )


def _merge_urls(*lists: list[ExtractedURL]) -> list[ExtractedURL]:
    by_url: dict[str, ExtractedURL] = {}
    for items in lists:
        for item in items:
            existing = by_url.get(item.url)
            if existing is None:
                by_url[item.url] = item
            elif item.display_text_mismatch and not existing.display_text_mismatch:
                by_url[item.url] = existing.model_copy(update={"display_text_mismatch": True})
    return list(by_url.values())


def parse_eml_bytes(raw_bytes: bytes) -> MessageEnvelope:
    """Parse raw .eml bytes into a normalized MessageEnvelope without executing attachments."""
    msg = email.message_from_bytes(raw_bytes, policy=policy.default)
    sender_display, sender_addr = parseaddr(msg.get("From", ""))
    sender_addr = sender_addr.strip().lower() or None
    sender_domain = _extract_domain(sender_addr) if sender_addr else None
    subject = msg.get("Subject")

    plain_parts: list[str] = []
    html_parts: list[str] = []
    attachments: list[AttachmentMeta] = []

    if msg.is_multipart():
        for part in msg.walk():
            if part.is_multipart():
                continue
            disp = (part.get_content_disposition() or "").lower()
            filename = part.get_filename()
            ctype = part.get_content_type()
            payload_bytes = part.get_payload(decode=True) or b""

            if disp == "attachment" or filename:
                attachments.append(
                    AttachmentMeta(
                        filename=filename or "unnamed",
                        mime_type=ctype,
                        size_bytes=len(payload_bytes),
                    )
                )
                continue

            if ctype == "text/plain":
                plain_parts.append(part.get_content() if isinstance(part.get_content(), str) else payload_bytes.decode("utf-8", errors="replace"))
            elif ctype == "text/html":
                html_parts.append(part.get_content() if isinstance(part.get_content(), str) else payload_bytes.decode("utf-8", errors="replace"))
    else:
        ctype = msg.get_content_type()
        content = msg.get_content()
        text_val = content if isinstance(content, str) else (msg.get_payload(decode=True) or b"").decode("utf-8", errors="replace")
        if ctype == "text/html":
            html_parts.append(text_val)
        else:
            plain_parts.append(text_val)

    html_urls: list[ExtractedURL] = []
    html_texts: list[str] = []
    for html in html_parts:
        converted, extracted = parse_html_to_text_and_urls(html)
        if converted:
            html_texts.append(converted)
        html_urls.extend(extracted)

    plain_body = "\n\n".join(plain_parts).strip()
    body_text = plain_body or "\n\n".join(html_texts).strip()
    plain_urls = extract_urls_from_text(plain_body) if plain_body else []
    all_urls = _merge_urls(html_urls, plain_urls)

    return MessageEnvelope(
        channel=Channel.EMAIL_EML,
        subject=subject,
        sender_display=sender_display or None,
        sender_address=sender_addr,
        sender_domain=sender_domain,
        auth_signals=_parse_auth_signals(msg, sender_domain),
        urls=all_urls,
        attachments_meta=attachments,
        body_text=body_text,
    )
