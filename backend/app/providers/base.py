"""Shared System 1 decision rubric, question specs, and provider interface."""

from dataclasses import dataclass
from typing import Protocol

from app.schemas import (
    MessageEnvelope,
    ProviderDecisionResult,
    ProviderName,
    QuestionMode,
    SpamTriageCategory,
    ThreatCategory,
)

# Estimated input token pricing (USD per 1M input tokens; output tokens = 0 for System 1).
PROVIDER_INPUT_USD_PER_1M: dict[ProviderName, float] = {
    ProviderName.GEMINI_DECISION: 0.10,
}


@dataclass(frozen=True)
class SignalSpec:
    """Definition of one orthogonal System 1 risk signal question."""

    key: str
    label: str
    instructions: str


SIGNAL_SPECS: list[SignalSpec] = [
    SignalSpec(
        key="signal_artificial_urgency",
        label="Artificial Urgency / Pressure",
        instructions=(
            "Does this message pressure the recipient with urgent deadlines, account suspension "
            "threats, or immediate compliance demands?"
        ),
    ),
    SignalSpec(
        key="signal_credential_request",
        label="Credential / OTP Harvesting",
        instructions=(
            "Does this message ask the recipient to log in, verify credentials, enter an OTP/MFA "
            "code, or confirm sensitive account details?"
        ),
    ),
    SignalSpec(
        key="signal_impersonation",
        label="Brand or Executive Impersonation",
        instructions=(
            "Does this message impersonate a trusted brand, bank, courier, government agency, or "
            "company executive, or show sender/reply-to/auth mismatches?"
        ),
    ),
    SignalSpec(
        key="signal_financial_lure",
        label="Financial / Invoice / Payment Lure",
        instructions=(
            "Does this message solicit a wire transfer, gift card purchase, unexpected invoice "
            "payment, bank detail change, or prize/refund claim?"
        ),
    ),
    SignalSpec(
        key="signal_suspicious_links",
        label="Suspicious URLs or Link Deception",
        instructions=(
            "Does this message contain deceptive links—such as typosquatted or lookalike domains, "
            "raw IP URLs, mismatched anchor text, or disguised redirects leading to credential or "
            "payment traps (excluding ordinary brand, bank, or newsletter tracking links)?"
        ),
    ),
    SignalSpec(
        key="signal_payload_or_qr",
        label="Risky Attachment or QR Lure",
        instructions=(
            "Does this message urge opening an unexpected attachment (PDF, archive, office macro, "
            "HTML file) or scanning an embedded QR code?"
        ),
    ),
]

THREAT_CATEGORY_CRITERIA: dict[str, str] = {
    ThreatCategory.BENIGN.value: (
        "Legitimate personal, business, or expected transactional message with no deceptive intent."
    ),
    ThreatCategory.CREDENTIAL_PHISHING.value: (
        "Deceptive email or page attempting to steal login credentials, MFA/OTP codes, or brand-impersonated account access."
    ),
    ThreatCategory.BEC_FRAUD.value: (
        "Business Email Compromise, executive/CEO impersonation, payroll diversion, gift-card scam, or fraudulent invoice/payment request."
    ),
    ThreatCategory.MALICIOUS_PAYLOAD.value: (
        "Message delivering dangerous attachments, malware lures, exploit links, or QR code (quishing) traps."
    ),
    ThreatCategory.SMISHING.value: (
        "SMS or mobile text scam involving fake delivery/customs alerts, banking warnings, OTP traps, or reward lures."
    ),
    ThreatCategory.SPAM.value: (
        "Unsolicited bulk marketing, promotional graymail, or low-quality outreach without credential or financial theft intent."
    ),
}

RISK_SCORE_CRITERIA: list[str] = [
    "Benign: clearly legitimate communication with no deceptive or risky indicators.",
    "Low / Noise: benign or mild marketing/graymail with negligible security risk.",
    "Suspicious: ambiguous or borderline indicators requiring user caution or verification.",
    "High Risk: strong social engineering, deceptive link/sender mismatch, or scam pattern.",
    "Critical Malicious: unmistakable phishing, BEC fraud, smishing, or malicious payload.",
]

IS_MALICIOUS_INSTRUCTIONS = (
    "Is this message malicious—such as phishing, credential harvesting, Business Email Compromise "
    "(BEC), smishing, financial scam, or malicious payload delivery?"
)
THREAT_CATEGORY_INSTRUCTIONS = "Classify this message into the single best-matching threat category."
RISK_SCORE_INSTRUCTIONS = "Rate the overall security risk severity of this message."

SPAM_TRIAGE_INSTRUCTIONS = (
    "This email was placed in the Spam folder. Determine whether it is a false positive "
    "(such as a genuine OTP/2FA login code needed by the user, an authentic security alert, "
    "or legitimate personal/transactional mail) or actual spam or a security threat."
)

SPAM_TRIAGE_CRITERIA: dict[str, str] = {
    SpamTriageCategory.GENUINE_OTP_OR_SECURITY.value: (
        "Authentic one-time passcode (OTP), 2FA verification code, password reset, or genuine "
        "account security notice from a real service that the user needs in their inbox."
    ),
    SpamTriageCategory.GENUINE_TRANSACTIONAL.value: (
        "Legitimate personal email, expected order/shipping receipt, bank statement, calendar "
        "invite, or normal business correspondence mistakenly placed in Spam."
    ),
    SpamTriageCategory.MARKETING_SPAM.value: (
        "Unsolicited promotional newsletter, cold sales outreach, or bulk marketing without "
        "credential or financial theft intent."
    ),
    SpamTriageCategory.MALICIOUS_THREAT.value: (
        "Phishing, fake OTP/login harvesting, BEC fraud, scam lure, or malicious payload that "
        "must remain out of the primary inbox."
    ),
}

SPAM_TRIAGE_REASONS: dict[SpamTriageCategory, str] = {
    SpamTriageCategory.GENUINE_OTP_OR_SECURITY: "Genuine OTP / 2FA or authentic security notice",
    SpamTriageCategory.GENUINE_TRANSACTIONAL: "Legitimate personal or transactional email",
    SpamTriageCategory.MARKETING_SPAM: "Unsolicited promotional or bulk spam",
    SpamTriageCategory.MALICIOUS_THREAT: "Malicious threat — keep in Spam",
}


def estimate_cost_usd(provider: ProviderName, input_tokens: int) -> float:
    """Compute estimated API cost in USD from input token count (System 1 has 0 output tokens)."""
    rate = PROVIDER_INPUT_USD_PER_1M.get(provider, 0.0)
    return round((max(input_tokens, 0) / 1_000_000.0) * rate, 8)


class DecisionProvider(Protocol):
    """Unified async interface implemented by all System 1 decision providers."""

    name: ProviderName
    supports_multimodal: bool

    def is_configured(self) -> bool:
        """Return True when the provider has required credentials configured."""
        ...

    async def evaluate(
        self,
        envelope: MessageEnvelope,
        mode: QuestionMode = QuestionMode.RUBRIC,
        spam_triage: bool = False,
    ) -> ProviderDecisionResult:
        """Evaluate a normalized MessageEnvelope in a single System 1 pass."""
        ...
