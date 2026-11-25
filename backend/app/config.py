"""Application configuration loaded from environment variables or .env."""

from functools import lru_cache
from pathlib import Path
from pydantic_settings import BaseSettings, SettingsConfigDict


ROOT_DIR = Path(__file__).resolve().parents[2]


class Settings(BaseSettings):
    """Runtime settings for the PhishGuard backend service."""

    model_config = SettingsConfigDict(
        env_file=(str(ROOT_DIR / ".env"), ".env"),
        env_file_encoding="utf-8",
        extra="ignore",
    )

    gemini_api_key: str = ""

    gemini_decision_model: str = "gemini-decision-1"
    gemini_baseline_model: str = "gemini-3.5-flash-lite"

    google_client_id: str = ""
    google_client_secret: str = ""
    google_redirect_uri: str = "http://127.0.0.1:8000/api/auth/google/callback"

    # Free-tier safety margins below Gemini 200 RPM and 50k TPM limits
    rate_limit_rpm: int = 150
    rate_limit_tpm: int = 42000

    phishguard_db_path: str = str(ROOT_DIR / "data" / "phishguard.db")
    phishguard_default_mask_pii: bool = True
    phishguard_cors_origins: str = "http://localhost:5173,chrome-extension://*"

    # 3-tier verdict thresholds (aligned to 0..4 rubric where 1=Low/Noise, 2=Suspicious, 3=High Risk)
    malicious_prob_threshold: float = 0.70
    suspicious_prob_threshold: float = 0.35
    malicious_score_threshold: float = 2.85
    suspicious_score_threshold: float = 2.15

    @property
    def cors_origin_list(self) -> list[str]:
        return [o.strip() for o in self.phishguard_cors_origins.split(",") if o.strip()]


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached application settings."""
    return Settings()
