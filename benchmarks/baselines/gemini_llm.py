"""Benchmark-only generative Gemini LLM baseline (never used in the live app)."""

import json
import time
from google import genai
from pydantic import BaseModel, Field

from app.schemas import MessageEnvelope, ProviderDecisionResult, ProviderName, QuestionMode, ThreatCategory


class LLMClassification(BaseModel):
    """Structured classification schema for generative LLM baseline comparison."""

    is_malicious_prob: float = Field(ge=0.0, le=1.0, description="Estimated probability [0,1] that message is malicious.")
    threat_category: ThreatCategory
    risk_score: float = Field(ge=0.0, le=4.0, description="Risk severity score from 0.0 (benign) to 4.0 (critical).")


# Approximate published rates for gemini-3.5-flash-lite (USD per 1M tokens)
BASELINE_INPUT_USD_PER_1M = 0.075
BASELINE_OUTPUT_USD_PER_1M = 0.30


class GeminiGenerativeBaseline:
    """Generative LLM baseline using Google Interactions API with store=False."""

    def __init__(self, api_key: str, model: str = "gemini-3.5-flash-lite") -> None:
        self._api_key = api_key
        self._model = model
        self._client = genai.Client(api_key=api_key) if api_key else None

    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def evaluate(self, envelope: MessageEnvelope) -> ProviderDecisionResult:
        if not self._client:
            raise RuntimeError("GEMINI_API_KEY is not configured.")

        state_json = json.dumps(envelope.to_decision_state(), ensure_ascii=False)
        prompt = (
            "You are a security classifier. Evaluate the message JSON below and return a JSON "
            "object matching the schema with is_malicious_prob in [0,1], threat_category, and "
            "risk_score in [0,4].\n\n"
            f"MESSAGE_JSON:\n{state_json}"
        )

        started = time.perf_counter()
        interaction = await self._client.aio.interactions.create(
            model=self._model,
            input=prompt,
            store=False,
            response_format={
                "type": "text",
                "mime_type": "application/json",
                "schema": LLMClassification.model_json_schema(),
            },
            timeout=30.0,
        )
        latency_ms = round((time.perf_counter() - started) * 1000.0, 2)

        parsed = LLMClassification.model_validate_json(interaction.output_text or "{}")
        usage = getattr(interaction, "usage", None)
        in_tok = int(getattr(usage, "total_input_tokens", 0) or 0)
        out_tok = int(getattr(usage, "total_output_tokens", 0) or 0)
        cost = round(
            (in_tok / 1_000_000.0) * BASELINE_INPUT_USD_PER_1M
            + (out_tok / 1_000_000.0) * BASELINE_OUTPUT_USD_PER_1M,
            8,
        )

        return ProviderDecisionResult(
            provider=ProviderName.GEMINI_DECISION,
            model=self._model,
            mode=QuestionMode.DIRECT,
            is_malicious_prob=round(parsed.is_malicious_prob, 4),
            threat_category=parsed.threat_category,
            category_probabilities={parsed.threat_category.value: 1.0},
            risk_score=round(parsed.risk_score, 4),
            confidence=round(max(parsed.is_malicious_prob, 1.0 - parsed.is_malicious_prob), 4),
            signals=[],
            latency_ms=latency_ms,
            input_tokens=in_tok,
            output_tokens=out_tok,
            estimated_cost_usd=cost,
        )
