"""Normalizers for plain email text, Gmail DOM extracts, and SMS/smishing messages."""

import re

from app.schemas import AttachmentMeta, Channel, MessageEnvelope
from app.parsers.url_utils import extract_urls_from_text

INVISIBLE_CHARS_RE = re.compile(r"[\u034f\u200b-\u200f\u2060\ufeff\u00ad]+")
WHITESPACE_RUN_RE = re.compile(r"[ \t\u00a0\u2007]+")
NEWLINE_RUN_RE = re.compile(r"\n{3,}")


def _clean_text(text: str) -> str:
    cleaned = INVISIBLE_CHARS_RE.sub("", text)
    cleaned = WHITESPACE_RUN_RE.sub(" ", cleaned)
    cleaned = NEWLINE_RUN_RE.sub("\n\n", cleaned)
    return cleaned.strip()


def parse_text_message(
    *,
    channel: Channel,
    body_text: str,
    subject: str | None = None,
    sender_display: str | None = None,
    sender_address: str | None = None,
    links: list[str] | None = None,
    link_items: list[tuple[str, str]] | None = None,
    attachments: list[str] | None = None,
) -> MessageEnvelope:
    """Normalize plain email text or SMS payload into a MessageEnvelope."""
    cleaned_addr = sender_address.strip().lower() if sender_address else None
    sender_domain = None
    if cleaned_addr and "@" in cleaned_addr:
        sender_domain = cleaned_addr.rsplit("@", 1)[-1] or None
    elif channel == Channel.SMS and cleaned_addr:
        sender_domain = cleaned_addr

    cleaned_body = _clean_text(body_text)
    urls = extract_urls_from_text(cleaned_body, extra_links=links, link_items=link_items)
    attachments_meta = [
        AttachmentMeta(filename=name.strip(), mime_type="application/octet-stream", size_bytes=0)
        for name in (attachments or [])
        if name.strip()
    ]
    return MessageEnvelope(
        channel=channel,
        subject=_clean_text(subject) if subject else None,
        sender_display=_clean_text(sender_display) if sender_display else None,
        sender_address=cleaned_addr,
        sender_domain=sender_domain,
        urls=urls,
        attachments_meta=attachments_meta,
        body_text=cleaned_body,
    )
