from pathlib import Path

from euvd_watch.config import Settings, get_settings


def test_defaults_are_sane():
    s = Settings()
    assert s.euvd_api_base.startswith("https://")
    assert 0 < s.min_confidence <= 1
    assert s.max_retries >= 1
    assert isinstance(s.cache_dir, Path)
    assert s.cache_ttl_seconds > 0
    assert s.http_timeout > 0
    assert 0 <= s.epss_threshold <= 1
    assert isinstance(s.use_kev, bool)


def test_env_overrides_apply(monkeypatch):
    monkeypatch.setenv("EUVD_WATCH_MIN_CONFIDENCE", "0.9")
    monkeypatch.setenv("EUVD_WATCH_USE_KEV", "false")
    s = Settings()
    assert s.min_confidence == 0.9
    assert s.use_kev is False


def test_get_settings_is_cached():
    assert get_settings() is get_settings()
