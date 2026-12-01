"""Google Gemini Decisions API (gemini-decision-1) System 1 provider."""

import json
import time
from typing import Any

from google import genai

from app.providers.base import (
    IS_MALICIOUS_INSTRUCTIONS,
    RISK_SCORE_CRITERIA,
    RISK_SCORE_INSTRUCTIONS,
    SIGNAL_SPECS,
    SPAM_TRIAGE_CRITERIA,
    SPAM_TRIAGE_INSTRUCTIONS,
    SPAM_TRIAGE_REASONS,
    THREAT_CATEGORY_CRITERIA,
    THREAT_CATEGORY_INSTRUCTIONS,
    estimate_cost_usd,
)
from app.schemas import (
    MessageEnvelope,
    ProviderDecisionResult,
    ProviderName,
    QuestionMode,
    SignalResult,
    SpamTriageCategory,
    SpamTriageResult,
    ThreatCategory,
)


def _build_questions(mode: QuestionMode, spam_triage: bool = False) -> dict[str, dict[str, Any]]:
    questions: dict[str, dict[str, Any]] = {
        "is_malicious": {
            "type": "noul",
            "instructions": IS_MALICIOUS_INSTRUCTIONS,
        },
        "threat_category": {
            "type": "choice",
            "instructions": THREAT_CATEGORY_INSTRUCTIONS,
            "criteria": THREAT_CATEGORY_CRITERIA,
        },
        "risk_level": {
            "type": "score",
            "instructions": RISK_SCORE_INSTRUCTIONS,
            "criteria": RISK_SCORE_CRITERIA,
        },
    }
    if mode == QuestionMode.RUBRIC:
        for spec in SIGNAL_SPECS:
            questions[spec.key] = {
                "type": "noul",
                "instructions": spec.instructions,
            }
    if spam_triage:
        questions["spam_triage"] = {
            "type": "choice",
            "instructions": SPAM_TRIAGE_INSTRUCTIONS,
            "criteria": SPAM_TRIAGE_CRITERIA,
        }
    return questions


def _build_input(envelope: MessageEnvelope) -> str | list[dict[str, Any]]:
    serialized_state = json.dumps(envelope.to_decision_state(), ensure_ascii=False)
    if not envelope.media_parts:
        return serialized_state

    blocks: list[dict[str, Any]] = [
        {"type": "text", "text": f"{serialized_state}\n"},
    ]
    for part in envelope.media_parts:
        if part.mime_type == "application/pdf":
            blocks.append(
                {
                    "type": "document",
                    "data": part.data_base64,
                    "mime_type": "application/pdf",
                }
            )
        elif part.mime_type.startswith("image/"):
            blocks.append(
                {
                    "type": "image",
                    "data": part.data_base64,
                    "mime_type": part.mime_type,
                }
            )
        else:
            raise ValueError(f"Unsupported multimodal MIME type for Gemini Decision 1: {part.mime_type}")
    return blocks


class GeminiDecisionProvider:
    """System 1 provider backed by Google Gemini Decisions API (v1beta)."""

    name = ProviderName.GEMINI_DECISION
    supports_multimodal = True

    def __init__(self, api_key: str, model: str = "gemini-decision-1") -> None:
        self._api_key = api_key
        self._model = model
        self._client = (
            genai.Client(api_key=api_key, http_options={"api_version": "v1beta"})
            if api_key
            else None
        )

    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def evaluate(
        self,
        envelope: MessageEnvelope,
        mode: QuestionMode = QuestionMode.RUBRIC,
        spam_triage: bool = False,
    ) -> ProviderDecisionResult:
        if not self._client:
            raise RuntimeError("GEMINI_API_KEY is not configured.")

        questions = _build_questions(mode, spam_triage=spam_triage)
        decision_input = _build_input(envelope)

        started = time.perf_counter()
        response = await self._client.aio.decisions.create(
            model=self._model,
            input=decision_input,
            questions=questions,
            timeout=30.0,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        answers = response.answers or {}
        malicious_ans = answers["is_malicious"]
        category_ans = answers["threat_category"]
        risk_ans = answers["risk_level"]

        is_malicious_prob = float(getattr(malicious_ans, "noul", 0.0))
        category_str = str(getattr(category_ans, "choice", ThreatCategory.BENIGN.value))
        try:
            threat_category = ThreatCategory(category_str)
        except ValueError:
            threat_category = ThreatCategory.BENIGN

        raw_cat_probs = getattr(category_ans, "probabilities", {}) or {}
        cat_probs = {str(k): float(v) for k, v in raw_cat_probs.items()}
        risk_score = float(getattr(risk_ans, "score", 0.0))
        confidence = float(
            getattr(malicious_ans, "confidence", max(is_malicious_prob, 1.0 - is_malicious_prob))
        )

        signals: list[SignalResult] = []
        if mode == QuestionMode.RUBRIC:
            for spec in SIGNAL_SPECS:
                sig_ans = answers.get(spec.key)
                prob = float(getattr(sig_ans, "noul", 0.0)) if sig_ans is not None else 0.0
                signals.append(
                    SignalResult(
                        key=spec.key,
                        label=spec.label,
                        probability=round(prob, 4),
                        triggered=prob >= 0.5,
                    )
                )

        triage_result: SpamTriageResult | None = None
        if spam_triage and "spam_triage" in answers:
            triage_ans = answers["spam_triage"]
            triage_str = str(
                getattr(triage_ans, "choice", SpamTriageCategory.MARKETING_SPAM.value)
            )
            try:
                triage_cat = SpamTriageCategory(triage_str)
            except ValueError:
                triage_cat = SpamTriageCategory.MARKETING_SPAM
            raw_triage_probs = getattr(triage_ans, "probabilities", {}) or {}
            triage_probs = {str(k): float(v) for k, v in raw_triage_probs.items()}
            fallback_conf = getattr(triage_ans, "confidence", 0.0)
            triage_conf = float(triage_probs.get(triage_cat.value, fallback_conf or 0.0))
            triage_result = SpamTriageResult(
                category=triage_cat,
                confidence=round(triage_conf, 4),
                probabilities=triage_probs,
                reason=SPAM_TRIAGE_REASONS.get(triage_cat, ""),
            )

        usage = getattr(response, "usage", None)
        input_tokens = int(getattr(usage, "total_input_tokens", 0) or 0)
        output_tokens = int(getattr(usage, "total_output_tokens", 0) or 0)

        return ProviderDecisionResult(
            provider=self.name,
            model=self._model,
            mode=mode,
            is_malicious_prob=round(is_malicious_prob, 4),
            threat_category=threat_category,
            category_probabilities=cat_probs,
            risk_score=round(risk_score, 4),
            risk_score_max=4.0,
            confidence=round(confidence, 4),
            signals=signals,
            latency_ms=latency_ms,
            input_tokens=input_tokens,
            output_tokens=output_tokens,
            estimated_cost_usd=estimate_cost_usd(self.name, input_tokens),
            spam_triage=triage_result,
        )
