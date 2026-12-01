"""Core Pydantic schemas shared across parsers, providers, API routes, and storage."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, Field


class Channel(str, Enum):
    EMAIL_TEXT = "email_text"
    EMAIL_EML = "email_eml"
    SMS = "sms"
    MULTIMODAL = "multimodal"


class ProviderName(str, Enum):
    GEMINI_DECISION = "gemini_decision"


class QuestionMode(str, Enum):
    RUBRIC = "rubric"
    DIRECT = "direct"


class Verdict(str, Enum):
    SAFE = "Safe"
    SUSPICIOUS = "Suspicious"
    MALICIOUS = "Malicious"


class ThreatCategory(str, Enum):
    BENIGN = "benign"
    CREDENTIAL_PHISHING = "credential_phishing"
    BEC_FRAUD = "bec_fraud"
    MALICIOUS_PAYLOAD = "malicious_payload"
    SMISHING = "smishing"
    SPAM = "spam"


class SpamTriageCategory(str, Enum):
    GENUINE_OTP_OR_SECURITY = "genuine_otp_or_security"
    GENUINE_TRANSACTIONAL = "genuine_transactional"
    MARKETING_SPAM = "marketing_spam"
    MALICIOUS_THREAT = "malicious_threat"


class SpamTriageResult(BaseModel):
    """Extra System 1 triage result for emails scanned from the Spam folder."""

    category: SpamTriageCategory
    confidence: float
    probabilities: dict[str, float] = Field(default_factory=dict)
    recommend_inbox_recovery: bool = False
    reason: str = ""


class AuthSignals(BaseModel):
    """Email authentication and routing indicators extracted from MIME headers."""

    spf: str | None = None
    dkim: str | None = None
    dmarc: str | None = None
    reply_to_mismatch: bool = False
    return_path_mismatch: bool = False


class ExtractedURL(BaseModel):
    """Normalized URL extracted from text or HTML anchor/form tags."""

    url: str
    domain: str
    is_shortener: bool = False
    is_ip_literal: bool = False
    display_text_mismatch: bool = False
    is_punycode: bool = False
    has_userinfo_at: bool = False
    has_unusual_port: bool = False
    has_brand_subdomain: bool = False
    is_form_action: bool = False

    @property
    def is_flagged(self) -> bool:
        return (
            self.is_shortener
            or self.is_ip_literal
            or self.display_text_mismatch
            or self.is_punycode
            or self.has_userinfo_at
            or self.has_unusual_port
            or self.has_brand_subdomain
            or self.is_form_action
        )


class AttachmentMeta(BaseModel):
    """Metadata for email attachments (never executed)."""

    filename: str
    mime_type: str
    size_bytes: int = 0


class MediaPart(BaseModel):
    """Raw multimodal payload part supported by Gemini Decision 1."""

    mime_type: str
    data_base64: str
    filename: str | None = None


class RedactionSummary(BaseModel):
    """Counts of PII elements masked locally prior to external API calls."""

    enabled: bool = True
    emails_masked: int = 0
    phones_masked: int = 0
    ids_masked: int = 0
    names_masked: int = 0

    @property
    def total_masked(self) -> int:
        return self.emails_masked + self.phones_masked + self.ids_masked + self.names_masked


class MessageEnvelope(BaseModel):
    """Unified normalized representation of an email, SMS, or multimodal input."""

    channel: Channel
    subject: str | None = None
    sender_display: str | None = None
    sender_address: str | None = None
    sender_domain: str | None = None
    auth_signals: AuthSignals = Field(default_factory=AuthSignals)
    urls: list[ExtractedURL] = Field(default_factory=list)
    attachments_meta: list[AttachmentMeta] = Field(default_factory=list)
    body_text: str = ""
    media_parts: list[MediaPart] = Field(default_factory=list)
    redaction_summary: RedactionSummary = Field(default_factory=RedactionSummary)

    def to_decision_state(self) -> dict[str, Any]:
        """Return a structured dictionary suitable for System 1 state serialization."""
        payload: dict[str, Any] = {
            "channel": self.channel.value,
            "body_text": self.body_text,
        }
        if self.subject:
            payload["subject"] = self.subject
        if self.sender_display or self.sender_address or self.sender_domain:
            payload["sender"] = {
                "display": self.sender_display,
                "address": self.sender_address,
                "domain": self.sender_domain,
            }
        if self.channel == Channel.EMAIL_EML:
            payload["auth_signals"] = self.auth_signals.model_dump()
        if self.attachments_meta:
            payload["attachments"] = [a.model_dump() for a in self.attachments_meta]
        if self.urls:
            prioritized_urls = sorted(
                self.urls,
                key=lambda u: not u.is_flagged,
            )
            payload["urls"] = [
                {
                    "domain": u.domain,
                    "url": u.url[:140] + ("..." if len(u.url) > 140 else ""),
                    "is_shortener": u.is_shortener,
                    "is_ip_literal": u.is_ip_literal,
                    "display_text_mismatch": u.display_text_mismatch,
                    "is_punycode": u.is_punycode,
                    "has_userinfo_at": u.has_userinfo_at,
                    "has_unusual_port": u.has_unusual_port,
                    "has_brand_subdomain": u.has_brand_subdomain,
                    "is_form_action": u.is_form_action,
                }
                for u in prioritized_urls[:25]
            ]
        return payload


class SignalResult(BaseModel):
    """Calibrated probability for an orthogonal risk signal."""

    key: str
    label: str
    probability: float
    triggered: bool


class ProviderDecisionResult(BaseModel):
    """Normalized System 1 output produced by any DecisionProvider."""

    provider: ProviderName
    model: str
    mode: QuestionMode
    is_malicious_prob: float
    threat_category: ThreatCategory
    category_probabilities: dict[str, float]
    risk_score: float
    risk_score_max: float = 4.0
    confidence: float
    signals: list[SignalResult] = Field(default_factory=list)
    latency_ms: float
    input_tokens: int = 0
    output_tokens: int = 0
    estimated_cost_usd: float = 0.0
    spam_triage: SpamTriageResult | None = None


class LinkItem(BaseModel):
    """Anchor href and visible display text extracted from HTML/Gmail DOM."""

    href: str
    text: str = ""


class ScanTextRequest(BaseModel):
    """Request body for /api/scan (plain email text, Gmail DOM payload, or SMS)."""

    channel: Channel = Channel.EMAIL_TEXT
    subject: str | None = None
    sender_display: str | None = None
    sender_address: str | None = None
    body_text: str = Field(..., min_length=1)
    links: list[str] = Field(default_factory=list)
    link_items: list[LinkItem] = Field(default_factory=list)
    attachments: list[str] = Field(default_factory=list)
    thread_key: str | None = None
    provider: ProviderName = ProviderName.GEMINI_DECISION
    mode: QuestionMode = QuestionMode.RUBRIC
    mask_pii: bool | None = None
    spam_triage: bool = False


class GmailScanRequest(BaseModel):
    """Request body for /api/scan/gmail using Gmail REST API OAuth."""

    message_id: str | None = None
    thread_id: str | None = None
    thread_key: str | None = None
    max_age_days: int | None = None
    mode: QuestionMode = QuestionMode.RUBRIC
    mask_pii: bool | None = None
    spam_triage: bool = False


class GmailMoveInboxRequest(BaseModel):
    """Request body for moving a false-positive Spam thread/message into Inbox."""

    thread_id: str | None = None
    message_id: str | None = None


class GmailMoveInboxResponse(BaseModel):
    """Confirmation after removing SPAM and adding INBOX label via Gmail API."""

    moved: bool = True
    thread_id: str = ""
    message_id: str = ""
    label_ids: list[str] = Field(default_factory=list)


class DemoGmailSendRequest(BaseModel):
    """Request to send a demo email (preset or custom) via the connected Gmail account."""

    preset: str | None = None
    to_email: str | None = None
    subject: str | None = None
    sender_display: str | None = None
    body_text: str | None = None


class DemoGmailSendResponse(BaseModel):
    """Confirmation payload after sending a demo email through Gmail."""

    sent: bool = True
    message_id: str
    thread_id: str
    to: str
    subject: str


class HistoryLookupRequest(BaseModel):
    """Batch lookup of existing scan verdicts by Gmail thread/message key."""

    thread_keys: list[str] = Field(default_factory=list, max_length=100)


class ScanResponse(BaseModel):
    """API response returned to the Web Dashboard and Gmail Chrome Extension."""

    scan_id: str
    created_at: str
    channel: Channel
    provider: ProviderName
    model: str
    mode: QuestionMode
    verdict: Verdict
    threat_category: ThreatCategory
    category_probabilities: dict[str, float]
    is_malicious_prob: float
    risk_score: float
    risk_score_normalized: float
    confidence: float
    signals: list[SignalResult]
    latency_ms: float
    input_tokens: int
    output_tokens: int
    estimated_cost_usd: float
    redaction_summary: RedactionSummary
    urls_detected: list[ExtractedURL]
    auth_signals: AuthSignals
    masked_preview: str
    in_spam: bool = False
    spam_triage: SpamTriageResult | None = None
    moved_to_inbox: bool = False


class FeedbackRequest(BaseModel):
    """User feedback on a historical scan."""

    feedback: str = Field(..., pattern="^(correct|false_positive|false_negative)$")


class HistoryItem(BaseModel):
    """Summary row stored in SQLite for the Scan History tab."""

    scan_id: str
    created_at: str
    channel: Channel
    provider: ProviderName
    model: str
    mode: QuestionMode
    verdict: Verdict
    threat_category: ThreatCategory
    risk_score: float
    confidence: float
    latency_ms: float
    input_tokens: int
    estimated_cost_usd: float
    masked_preview: str
    user_feedback: str | None = None
    signals: list[SignalResult] = Field(default_factory=list)
    in_spam: bool = False
    spam_triage: SpamTriageResult | None = None
    moved_to_inbox: bool = False
