from __future__ import annotations

import ipaddress
import re
import socket
from urllib.parse import unquote, urlparse

ALLOWED_HOSTS = frozenset({"github.com", "raw.githubusercontent.com"})
_VALID_SEGMENT = re.compile(r"^[A-Za-z0-9._-]+$")


def validate_github_url(url: str) -> tuple[str, str]:
    """Validate public GitHub URLs and reject traversal, private IPs, credentials, or ports."""
    raw = (url or "").strip()
    if not raw:
        raise ValueError("URL cannot be empty.")

    if "\\" in raw or "%2e" in raw.lower():
        raise ValueError("Encoded or backslash path traversal is not allowed.")

    parsed = urlparse(raw)
    if parsed.scheme != "https":
        raise ValueError("Only https:// GitHub URLs are allowed.")
    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL are not allowed.")
    if parsed.port is not None:
        raise ValueError("Custom ports are not allowed.")
    if parsed.query or parsed.fragment:
        raise ValueError("Query strings and URL fragments are not allowed.")

    host = (parsed.hostname or "").lower().rstrip(".")
    if not host or host not in ALLOWED_HOSTS:
        raise ValueError("Host must be github.com or raw.githubusercontent.com.")

    try:
        ipaddress.ip_address(host)
    except ValueError:
        pass
    else:
        raise ValueError("IP literals are not allowed.")

    parts = [unquote(seg) for seg in parsed.path.split("/") if seg]
    if any(seg in {".", ".."} or "\\" in seg or "/" in seg for seg in parts):
        raise ValueError("Path traversal segments are not allowed.")

    if host == "raw.githubusercontent.com":
        if len(parts) < 4:
            raise ValueError("Raw URL must contain owner/repo/branch/path.")
        if not all(_VALID_SEGMENT.match(seg) for seg in parts):
            raise ValueError("Invalid characters in raw GitHub URL path.")
        return ("raw", f"https://raw.githubusercontent.com/{'/'.join(parts)}")

    if len(parts) < 2:
        raise ValueError("Repository URL must include owner and repository name.")

    owner = parts[0]
    repo = parts[1].removesuffix(".git")
    if not _VALID_SEGMENT.match(owner) or not _VALID_SEGMENT.match(repo):
        raise ValueError("Invalid GitHub owner or repository name.")

    return ("repo", f"{owner}/{repo}")


def verify_public_dns(hostname: str) -> None:
    """Resolve hostname and ensure every returned IP is globally routable (anti-DNS-rebinding)."""
    try:
        infos = socket.getaddrinfo(hostname, 443, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ValueError(f"DNS resolution failed for {hostname}.") from exc

    if not infos:
        raise ValueError(f"No DNS records resolved for {hostname}.")

    for entry in infos:
        ip_str = entry[4][0].split("%", 1)[0]
        ip = ipaddress.ip_address(ip_str)
        if not ip.is_global:
            raise ValueError(f"Resolved non-public IP address ({ip}) is blocked.")


def sanitize_reference_url(url: str | None) -> str | None:
    """Allow only safe https:// advisory links to prevent Stored XSS via javascript:/data: URIs."""
    if not url:
        return None
    cleaned = url.strip()
    parsed = urlparse(cleaned)
    if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password:
        return None
    return cleaned
