from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import quote


def _env_flag(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def read_secret_or_env(env_name: str, default: str = "") -> str:
    """Prefer `<env_name>_FILE` (Docker Secrets) over plain environment variables."""
    file_path = os.getenv(f"{env_name}_FILE", "").strip()
    if file_path:
        p = Path(file_path)
        if p.is_file():
            return p.read_text(encoding="utf-8").strip()
    return os.getenv(env_name, default).strip()


@dataclass(frozen=True)
class Settings:
    database_url: str
    redis_url: str
    cache_ttl_hours: int
    offline_fallback: bool
    github_token: str
    max_manifest_packages: int
    http_timeout_sec: float
    api_key: str = ""
    enable_docs: bool = False


def _build_database_url() -> str:
    explicit = os.getenv("DATABASE_URL", "").strip()
    pg_password_file = os.getenv("POSTGRES_PASSWORD_FILE", "").strip()
    if explicit and not pg_password_file:
        return explicit

    user = os.getenv("POSTGRES_USER", "depcairn").strip()
    password = read_secret_or_env("POSTGRES_PASSWORD", "depcairn")
    host = os.getenv("POSTGRES_HOST", "postgres").strip()
    port = os.getenv("POSTGRES_PORT", "5432").strip()
    db = os.getenv("POSTGRES_DB", "depcairn").strip()
    return f"postgresql://{quote(user, safe='')}:{quote(password, safe='')}@{host}:{port}/{db}"


def _build_redis_url() -> str:
    explicit = os.getenv("REDIS_URL", "").strip()
    redis_pw_file = os.getenv("REDIS_PASSWORD_FILE", "").strip()
    if explicit and not redis_pw_file:
        return explicit

    password = read_secret_or_env("REDIS_PASSWORD", "")
    host = os.getenv("REDIS_HOST", "redis").strip()
    port = os.getenv("REDIS_PORT", "6379").strip()
    if password:
        return f"redis://:{quote(password, safe='')}@{host}:{port}/0"
    return f"redis://{host}:{port}/0"


def get_settings() -> Settings:
    return Settings(
        database_url=_build_database_url(),
        redis_url=_build_redis_url(),
        cache_ttl_hours=max(1, int(os.getenv("DEPCAIRN_CACHE_TTL_HOURS", "6"))),
        offline_fallback=_env_flag("DEPCAIRN_OFFLINE_FALLBACK", False),
        github_token=read_secret_or_env("GITHUB_TOKEN", ""),
        max_manifest_packages=max(1, int(os.getenv("MAX_MANIFEST_PACKAGES", "300"))),
        http_timeout_sec=float(os.getenv("DEPCAIRN_HTTP_TIMEOUT_SEC", "8.0")),
        api_key=read_secret_or_env("DEPCAIRN_API_KEY", ""),
        enable_docs=_env_flag("DEPCAIRN_ENABLE_DOCS", False),
    )
