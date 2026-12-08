from __future__ import annotations

import ipaddress
import re
from urllib.parse import urlparse

ALLOWED_HOSTS = frozenset({"github.com", "raw.githubusercontent.com"})
_VALID_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_github_url(url: str) -> tuple[str, str]:
    """Validate public GitHub URLs and reject private IPs, credentials, or custom ports."""
    raw = (url or "").strip()
    if not raw:
        raise ValueError("URL cannot be empty.")

    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise ValueError("Only https:// GitHub URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL are not allowed.")
    if parsed.port is not None:
        raise ValueError("Custom ports are not allowed.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host not in ALLOWED_HOSTS:
        raise ValueError("Host must be github.com or raw.githubusercontent.com.")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not allowed.")

    parts = [seg for seg in parsed.path.split("/") if seg]
    if host == "raw.githubusercontent.com":
        if len(parts) < 4:
            raise ValueError("Raw URL must contain owner/repo/branch/path.")
        return ("raw", f"https://raw.githubusercontent.com/{'/'.join(parts)}")

    if len(parts) < 2:
        raise ValueError("Repository URL must include owner and repository name.")

    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if not _VALID_SEGMENT.match(owner) or not _VALID_SEGMENT.match(repo):
        raise ValueError("Invalid GitHub owner or repository name.")

    return ("repo", f"{owner}/{repo}")
