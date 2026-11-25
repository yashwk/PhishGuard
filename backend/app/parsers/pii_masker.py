"""Format-preserving local PII masking before external System 1 API calls."""

import re
from app.schemas import MessageEnvelope, RedactionSummary

URL_PROTECT_RE = re.compile(r"https?://[^\s<>\"'\)\]]+", re.IGNORECASE)
EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+)@([a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")
PHONE_RE = re.compile(
    r"(?<!\w)(?:\+?\d{1,3}[-.\s]?)?(?:\(?\d{3}\)?[-.\s]?\d{3}[-.\s]?\d{4}|\d{3}[-.\s]\d{4,})(?!\w)"
)
LONG_ID_RE = re.compile(
    r"\b(?:\d{4}[-\s]?){2,4}\d{2,4}\b|\b\d{9,19}\b|\b(?=[0-9a-f]{20,}\b)(?=.*\d)[0-9a-f]{20,}\b",
    re.IGNORECASE,
)
GREETING_NAME_RE = re.compile(
    r"\b(Dear|Hi|Hello|Attention|Attn)\s+([A-Z][a-z]{1,20}(?:\s+[A-Z][a-z]{1,20})?)(?=[,:\n])"
)

PROTECTED_GREETING_WORDS = {
    "customer",
    "user",
    "member",
    "client",
    "team",
    "sir",
    "madam",
    "valued",
    "account",
    "support",
    "admin",
}


class _MaskState:
    def __init__(self) -> None:
        self.email_map: dict[str, str] = {}
        self.phone_map: dict[str, str] = {}
        self.id_map: dict[str, str] = {}
        self.name_map: dict[str, str] = {}

    def mask_email(self, match: re.Match[str]) -> str:
        local, domain = match.group(1), match.group(2)
        key = f"{local.lower()}@{domain.lower()}"
        if key not in self.email_map:
            self.email_map[key] = f"<EMAIL_{len(self.email_map) + 1}>"
        return f"{self.email_map[key]}@{domain}"

    def mask_phone(self, match: re.Match[str]) -> str:
        val = match.group(0).strip()
        if val not in self.phone_map:
            self.phone_map[val] = f"<PHONE_{len(self.phone_map) + 1}>"
        return self.phone_map[val]

    def mask_id(self, match: re.Match[str]) -> str:
        val = match.group(0)
        if val not in self.id_map:
            self.id_map[val] = f"<ID_{len(self.id_map) + 1}>"
        return self.id_map[val]

    def mask_greeting_name(self, match: re.Match[str]) -> str:
        salutation, name = match.group(1), match.group(2)
        if name.lower() in PROTECTED_GREETING_WORDS:
            return match.group(0)
        if name not in self.name_map:
            self.name_map[name] = f"<PERSON_{len(self.name_map) + 1}>"
        return f"{salutation} {self.name_map[name]}"


def _mask_text(text: str, state: _MaskState) -> str:
    if not text:
        return text

    # Temporarily shield URLs so numeric query params/paths are never mangled as phones or IDs.
    protected_urls: list[str] = []

    def _shield_url(match: re.Match[str]) -> str:
        token = f"__PHISHGUARD_URL_{len(protected_urls)}__"
        protected_urls.append(match.group(0))
        return token

    working = URL_PROTECT_RE.sub(_shield_url, text)
    working = EMAIL_RE.sub(state.mask_email, working)
    working = LONG_ID_RE.sub(state.mask_id, working)
    working = PHONE_RE.sub(state.mask_phone, working)
    working = GREETING_NAME_RE.sub(state.mask_greeting_name, working)

    for idx, original_url in enumerate(protected_urls):
        # Mask personal email parameters inside URLs while keeping domain and path intact.
        masked_url = EMAIL_RE.sub(state.mask_email, original_url)
        working = working.replace(f"__PHISHGUARD_URL_{idx}__", masked_url)
    return working


def mask_envelope_pii(envelope: MessageEnvelope, enabled: bool = True) -> MessageEnvelope:
    """Return a copy of MessageEnvelope with format-preserving PII masking applied."""
    if not enabled:
        return envelope.model_copy(
            update={"redaction_summary": RedactionSummary(enabled=False)}
        )

    state = _MaskState()
    masked_subject = _mask_text(envelope.subject or "", state) if envelope.subject else None
    masked_body = _mask_text(envelope.body_text, state)

    masked_addr = envelope.sender_address
    masked_domain = envelope.sender_domain
    if masked_addr and "@" in masked_addr:
        masked_addr = EMAIL_RE.sub(state.mask_email, masked_addr)
    elif masked_addr and PHONE_RE.fullmatch(masked_addr):
        masked_addr = PHONE_RE.sub(state.mask_phone, masked_addr)
        if masked_domain == envelope.sender_address:
            masked_domain = masked_addr

    masked_display = _mask_text(envelope.sender_display or "", state) if envelope.sender_display else None
    summary = RedactionSummary(
        enabled=True,
        emails_masked=len(state.email_map),
        phones_masked=len(state.phone_map),
        ids_masked=len(state.id_map),
        names_masked=len(state.name_map),
    )
    return envelope.model_copy(
        update={
            "subject": masked_subject,
            "sender_display": masked_display,
            "sender_address": masked_addr,
            "sender_domain": masked_domain,
            "body_text": masked_body,
            "redaction_summary": summary,
        }
    )
