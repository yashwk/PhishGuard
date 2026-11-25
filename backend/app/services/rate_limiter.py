"""Sliding-window RPM and TPM rate limiter protecting Gemini free-tier quotas."""

import asyncio
from collections import deque
import time


class RateLimitExceededError(RuntimeError):
    """Raised when a request would exceed configured RPM or TPM safety ceilings."""

    def __init__(self, message: str, retry_after_sec: float) -> None:
        super().__init__(message)
        self.retry_after_sec = retry_after_sec


class SlidingWindowRateLimiter:
    """Tracks requests and token counts over a 60-second rolling window."""

    def __init__(self, max_rpm: int = 150, max_tpm: int = 42000) -> None:
        self.max_rpm = max(1, max_rpm)
        self.max_tpm = max(1000, max_tpm)
        self._lock = asyncio.Lock()
        self._events: deque[tuple[float, int]] = deque()

    def _prune(self, now: float) -> None:
        cutoff = now - 60.0
        while self._events and self._events[0][0] <= cutoff:
            self._events.popleft()

    async def acquire(self, estimated_tokens: int = 900) -> int:
        """Reserve one request slot and estimated tokens, or raise RateLimitExceededError."""
        async with self._lock:
            now = time.monotonic()
            self._prune(now)

            used_reqs = len(self._events)
            used_tokens = sum(tok for _, tok in self._events)

            if used_reqs >= self.max_rpm:
                wait = max(1.0, 60.0 - (now - self._events[0][0]))
                raise RateLimitExceededError(
                    f"RPM safety cap ({self.max_rpm}/min) reached. Retry in {int(wait)}s.",
                    retry_after_sec=wait,
                )

            if used_tokens + estimated_tokens > self.max_tpm and self._events:
                wait = max(1.0, 60.0 - (now - self._events[0][0]))
                raise RateLimitExceededError(
                    f"TPM safety cap ({self.max_tpm} tokens/min) reached. Retry in {int(wait)}s.",
                    retry_after_sec=wait,
                )

            entry = (now, estimated_tokens)
            self._events.append(entry)
            return id(entry)

    async def record_actual_tokens(self, estimated_tokens: int, actual_tokens: int) -> None:
        """Adjust latest window accounting with actual input tokens reported by the API."""
        delta = actual_tokens - estimated_tokens
        if delta == 0:
            return
        async with self._lock:
            now = time.monotonic()
            self._prune(now)
            if delta > 0:
                self._events.append((now, delta))
            elif self._events:
                # Trim over-estimated reservation safely from most recent events
                remaining = -delta
                updated: deque[tuple[float, int]] = deque()
                for ts, tok in reversed(self._events):
                    if remaining > 0 and tok > 0:
                        reduce_by = min(tok, remaining)
                        tok -= reduce_by
                        remaining -= reduce_by
                    updated.appendleft((ts, tok))
                self._events = updated

    async def status(self) -> dict[str, int]:
        async with self._lock:
            self._prune(time.monotonic())
            return {
                "rpm_used": len(self._events),
                "rpm_limit": self.max_rpm,
                "tpm_used": sum(tok for _, tok in self._events),
                "tpm_limit": self.max_tpm,
            }
