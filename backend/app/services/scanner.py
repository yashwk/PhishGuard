"""Core scanning orchestration service."""

from datetime import datetime, timezone
import uuid

from app.config import Settings
from app.db import PhishGuardDB
from app.parsers.pii_masker import mask_envelope_pii
from app.providers.base import DecisionProvider, SPAM_TRIAGE_REASONS
from app.providers.gemini_decision import GeminiDecisionProvider
from app.services.rate_limiter import SlidingWindowRateLimiter
from app.schemas import (
    MessageEnvelope,
    ProviderDecisionResult,
    ProviderName,
    QuestionMode,
    ScanResponse,
    SpamTriageCategory,
    SpamTriageResult,
    ThreatCategory,
    Verdict,
)


def derive_verdict(result: ProviderDecisionResult, settings: Settings) -> Verdict:
    """Map calibrated System 1 probabilities and risk score into a 3-tier verdict."""
    # Spam/marketing without credential/BEC/payload intent stays below Malicious unless threat prob is high.
    if (
        result.threat_category == ThreatCategory.SPAM
        and result.is_malicious_prob < settings.malicious_prob_threshold
    ):
        if (
            result.is_malicious_prob >= settings.suspicious_prob_threshold
            or result.risk_score >= settings.suspicious_score_threshold
        ):
            return Verdict.SUSPICIOUS
        return Verdict.SAFE

    if (
        result.is_malicious_prob >= settings.malicious_prob_threshold
        or result.risk_score >= settings.malicious_score_threshold
    ):
        return Verdict.MALICIOUS

    if (
        result.is_malicious_prob >= settings.suspicious_prob_threshold
        or result.risk_score >= settings.suspicious_score_threshold
        or (
            result.threat_category not in {ThreatCategory.BENIGN, ThreatCategory.SPAM}
            and result.is_malicious_prob >= 0.25
        )
    ):
        return Verdict.SUSPICIOUS

    return Verdict.SAFE


def _build_preview(envelope: MessageEnvelope, max_len: int = 160) -> str:
    prefix = f"[{envelope.subject}] " if envelope.subject else ""
    combined = " ".join(f"{prefix}{envelope.body_text}".split())
    if len(combined) <= max_len:
        return combined
    return combined[: max_len - 3] + "..."


class ScannerService:
    """Coordinates PII masking, System 1 provider inference, verdict mapping, and persistence."""

    def __init__(self, settings: Settings, db: PhishGuardDB) -> None:
        self.settings = settings
        self.db = db
        self.rate_limiter = SlidingWindowRateLimiter(
            max_rpm=settings.rate_limit_rpm,
            max_tpm=settings.rate_limit_tpm,
        )
        self.providers: dict[ProviderName, DecisionProvider] = {
            ProviderName.GEMINI_DECISION: GeminiDecisionProvider(
                api_key=settings.gemini_api_key,
                model=settings.gemini_decision_model,
            ),
        }

    def provider_status(self) -> dict[str, dict[str, object]]:
        return {
            name.value: {
                "configured": provider.is_configured(),
                "supports_multimodal": provider.supports_multimodal,
            }
            for name, provider in self.providers.items()
        }

    async def scan(
        self,
        envelope: MessageEnvelope,
        *,
        provider_name: ProviderName = ProviderName.GEMINI_DECISION,
        mode: QuestionMode = QuestionMode.RUBRIC,
        mask_pii: bool | None = None,
        thread_key: str | None = None,
        spam_triage: bool = False,
    ) -> ScanResponse:
        use_mask = self.settings.phishguard_default_mask_pii if mask_pii is None else mask_pii
        sanitized = mask_envelope_pii(envelope, enabled=use_mask)

        # Conservative pre-flight token estimate (~4 chars/token + ~550 rubric prompt overhead)
        est_tokens = max(450, (len(sanitized.body_text) // 4) + (650 if mode == QuestionMode.RUBRIC else 350))
        await self.rate_limiter.acquire(estimated_tokens=est_tokens)

        provider = self.providers[provider_name]
        decision = await provider.evaluate(sanitized, mode=mode, spam_triage=spam_triage)
        await self.rate_limiter.record_actual_tokens(est_tokens, decision.input_tokens)
        verdict = derive_verdict(decision, self.settings)

        triage_out: SpamTriageResult | None = None
        if decision.spam_triage is not None:
            triage = decision.spam_triage
            is_genuine = triage.category in {
                SpamTriageCategory.GENUINE_OTP_OR_SECURITY,
                SpamTriageCategory.GENUINE_TRANSACTIONAL,
            }
            recommend_recovery = (
                verdict == Verdict.SAFE
                and decision.is_malicious_prob < 0.25
                and is_genuine
                and triage.confidence >= 0.65
            )
            triage_out = SpamTriageResult(
                category=triage.category,
                confidence=triage.confidence,
                probabilities=triage.probabilities,
                recommend_inbox_recovery=recommend_recovery,
                reason=triage.reason or SPAM_TRIAGE_REASONS.get(triage.category, ""),
            )

        scan_id = uuid.uuid4().hex
        created_at = datetime.now(timezone.utc).isoformat()
        masked_preview = _build_preview(sanitized)

        response = ScanResponse(
            scan_id=scan_id,
            created_at=created_at,
            channel=sanitized.channel,
            provider=decision.provider,
            model=decision.model,
            mode=decision.mode,
            verdict=verdict,
            threat_category=decision.threat_category,
            category_probabilities=decision.category_probabilities,
            is_malicious_prob=decision.is_malicious_prob,
            risk_score=decision.risk_score,
            risk_score_normalized=round(decision.risk_score / decision.risk_score_max, 4),
            confidence=decision.confidence,
            signals=decision.signals,
            latency_ms=decision.latency_ms,
            input_tokens=decision.input_tokens,
            output_tokens=decision.output_tokens,
            estimated_cost_usd=decision.estimated_cost_usd,
            redaction_summary=sanitized.redaction_summary,
            urls_detected=sanitized.urls,
            auth_signals=sanitized.auth_signals,
            masked_preview=masked_preview,
            in_spam=spam_triage,
            spam_triage=triage_out,
            moved_to_inbox=False,
        )

        await self.db.insert_scan(
            {
                "scan_id": scan_id,
                "created_at": created_at,
                "channel": sanitized.channel.value,
                "provider": decision.provider.value,
                "model": decision.model,
                "mode": decision.mode.value,
                "verdict": verdict.value,
                "threat_category": decision.threat_category.value,
                "is_malicious_prob": decision.is_malicious_prob,
                "risk_score": decision.risk_score,
                "confidence": decision.confidence,
                "latency_ms": decision.latency_ms,
                "input_tokens": decision.input_tokens,
                "output_tokens": decision.output_tokens,
                "estimated_cost_usd": decision.estimated_cost_usd,
                "signals": [s.model_dump() for s in decision.signals],
                "redaction_summary": sanitized.redaction_summary.model_dump(),
                "masked_preview": masked_preview,
                "thread_key": thread_key,
                "in_spam": spam_triage,
                "spam_triage": triage_out.model_dump() if triage_out else None,
                "moved_to_inbox": False,
            }
        )
        return response
