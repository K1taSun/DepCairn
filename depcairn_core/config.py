from __future__ import annotations

import os
from dataclasses import dataclass


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str
    cache_ttl_hours: int
    offline_fallback: bool
    github_token: str
    max_manifest_packages: int
    http_timeout_sec: float


def get_settings() -> Settings:
    return Settings(
        database_url=os.getenv(
            "DATABASE_URL",
            "postgresql://depcairn:depcairn@postgres:5432/depcairn",
        ),
        redis_url=os.getenv("REDIS_URL", "redis://redis:6379/0"),
        cache_ttl_hours=max(1, int(os.getenv("DEPCAIRN_CACHE_TTL_HOURS", "6"))),
        offline_fallback=_env_flag("DEPCAIRN_OFFLINE_FALLBACK", False),
        github_token=os.getenv("GITHUB_TOKEN", "").strip(),
        max_manifest_packages=max(1, int(os.getenv("MAX_MANIFEST_PACKAGES", "300"))),
        http_timeout_sec=float(os.getenv("DEPCAIRN_HTTP_TIMEOUT_SEC", "8.0")),
    )
