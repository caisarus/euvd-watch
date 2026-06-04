"""Central configuration for euvd-watch (env-driven via pydantic-settings)."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings, read from `EUVD_WATCH_*` env vars and an optional `.env` file."""

    model_config = SettingsConfigDict(
        env_prefix="EUVD_WATCH_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    euvd_api_base: str = "https://euvdservices.enisa.europa.eu/api"
    cache_dir: Path = Path(".euvd-watch/cache")
    cache_ttl_seconds: int = 6 * 3600
    http_timeout: float = 15.0
    max_retries: int = 5
    min_confidence: float = 0.7
    epss_threshold: float = 0.5
    use_kev: bool = True


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return a process-wide cached `Settings` instance."""
    return Settings()
