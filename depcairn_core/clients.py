from __future__ import annotations

import hashlib
import json
import logging
from datetime import datetime, timezone
from typing import Any

from depcairn_core.config import Settings, get_settings
from depcairn_core.parsers import (
    ParsedBaseImage,
    ParsedDependency,
    parse_dockerfile,
    parse_package_json,
    parse_pyproject_toml,
    parse_requirements_txt,
)
from depcairn_core.scoring import calculate_health_score
from depcairn_core.ssrf import sanitize_reference_url, validate_github_url, verify_public_dns

logger = logging.getLogger("depcairn.clients")
MAX_REMOTE_MANIFEST_BYTES = 512_000

_OFFLINE_VULNS: dict[tuple[str, str, str], list[dict[str, str]]] = {
    ("PyPI", "jinja2", "2.4.1"): [
        {
            "id": "GHSA-vqj2-4v8m-8vrq",
            "severity": "HIGH",
            "title": "Jinja2 sandbox escape and XSS vulnerabilities in 2.4.1",
            "reference": "https://osv.dev/vulnerability/GHSA-vqj2-4v8m-8vrq",
        },
        {
            "id": "GHSA-h5c8-rqwp-cp95",
            "severity": "MEDIUM",
            "title": "Jinja2 CRLF injection / template escaping flaw",
            "reference": "https://osv.dev/vulnerability/GHSA-h5c8-rqwp-cp95",
        },
    ],
    ("PyPI", "requests", "2.19.0"): [
        {
            "id": "GHSA-x84v-xcm2-53pg",
            "severity": "CRITICAL",
            "title": "Requests exposes Authorization header on cross-origin redirect",
            "reference": "https://osv.dev/vulnerability/GHSA-x84v-xcm2-53pg",
        }
    ],
    ("PyPI", "pyyaml", "5.3"): [
        {
            "id": "GHSA-8q59-q68h-6hv4",
            "severity": "CRITICAL",
            "title": "PyYAML arbitrary code execution via FullLoader",
            "reference": "https://osv.dev/vulnerability/GHSA-8q59-q68h-6hv4",
        }
    ],
    ("npm", "lodash", "4.17.15"): [
        {
            "id": "GHSA-p6mc-m468-83gw",
            "severity": "HIGH",
            "title": "Lodash prototype pollution in zipObjectDeep",
            "reference": "https://osv.dev/vulnerability/GHSA-p6mc-m468-83gw",
        }
    ],
    ("npm", "minimist", "1.2.0"): [
        {
            "id": "GHSA-xvch-5gv4-984h",
            "severity": "CRITICAL",
            "title": "minimist prototype pollution vulnerability",
            "reference": "https://osv.dev/vulnerability/GHSA-xvch-5gv4-984h",
        }
    ],
    ("npm", "axios", "0.21.0"): [
        {
            "id": "GHSA-4w2v-q235-vp99",
            "severity": "HIGH",
            "title": "axios SSRF and ReDoS vulnerabilities in 0.21.0",
            "reference": "https://osv.dev/vulnerability/GHSA-4w2v-q235-vp99",
        }
    ],
}

_OFFLINE_ABANDONED: set[tuple[str, str]] = {
    ("PyPI", "nose"),
    ("npm", "request"),
}

_OFFLINE_EOL: dict[tuple[str, str], str] = {
    ("python", "3.8"): "2024-10-07",
    ("python", "3.7"): "2023-06-27",
    ("nodejs", "16"): "2023-09-11",
    ("nodejs", "18"): "2025-04-30",
    ("alpine", "3.14"): "2023-05-01",
    ("debian", "10"): "2024-06-30",
}


def _cache_key(provider: str, raw_id: str) -> str:
    digest = hashlib.sha256(raw_id.encode("utf-8")).hexdigest()[:24]
    return f"depcairn:cache:{provider}:{digest}"


def _cache_get(redis_client: Any, key: str) -> Any | None:
    if redis_client is None:
        return None
    try:
        raw = redis_client.get(key)
        return json.loads(raw) if raw else None
    except (json.JSONDecodeError, OSError, ValueError) as exc:
        logger.debug("Cache read skipped for %s: %s", key, exc)
        return None


def _cache_set(redis_client: Any, key: str, payload: Any, ttl_seconds: int) -> None:
    if redis_client is None:
        return
    try:
        redis_client.setex(key, ttl_seconds, json.dumps(payload))
    except (OSError, TypeError, ValueError) as exc:
        logger.debug("Cache write skipped for %s: %s", key, exc)


def _map_cvss_score(score_val: float) -> str:
    if score_val >= 9.0:
        return "CRITICAL"
    if score_val >= 7.0:
        return "HIGH"
    if score_val >= 4.0:
        return "MEDIUM"
    return "LOW"


def _extract_osv_severity(vuln_data: dict[str, Any]) -> str:
    db_sev = vuln_data.get("database_specific", {}).get("severity")
    if isinstance(db_sev, str) and db_sev.upper() in {"CRITICAL", "HIGH", "MEDIUM", "LOW"}:
        return db_sev.upper()

    for sev in vuln_data.get("severity", []):
        score_str = str(sev.get("score", ""))
        if score_str.replace(".", "", 1).isdigit():
            return _map_cvss_score(float(score_str))
        if "CVSS:3" in score_str:
            if "/C:H/I:H/A:H" in score_str:
                return "CRITICAL"
            if "/C:H" in score_str or "/I:H" in score_str:
                return "HIGH"
    return "MEDIUM"


def _create_http_client(settings: Settings):
    import httpx

    headers = {"User-Agent": "DepCairn/1.0"}
    if settings.github_token:
        headers["Authorization"] = f"Bearer {settings.github_token}"
    return httpx.Client(timeout=settings.http_timeout_sec, headers=headers, follow_redirects=False)


class SupplyChainClient:
    """Queries OSV.dev, PyPI, npm, endoflife.date, and GitHub with Redis caching."""

    def __init__(self, settings: Settings | None = None, redis_client: Any = None, http_client: Any = None):
        self.settings = settings or get_settings()
        self.redis = redis_client
        self._injected_http = http_client

    def _get_http(self):
        if self._injected_http is not None:
            return self._injected_http, False
        return _create_http_client(self.settings), True

    def query_osv_batch(self, deps: list[ParsedDependency]) -> list[dict[str, Any]]:
        pinnable = [d for d in deps if d.version]
        if not pinnable:
            return []

        if self.settings.offline_fallback:
            return self._offline_osv_lookup(pinnable)

        import httpx

        ttl = self.settings.cache_ttl_hours * 3600
        # Never combine top-level `version` and a versioned `purl` in OSV querybatch.
        queries = [
            {"package": {"ecosystem": d.ecosystem, "name": d.name}, "version": d.version}
            for d in pinnable
        ]
        batch_key = _cache_key("osv_batch", json.dumps(queries, sort_keys=True))
        cached = _cache_get(self.redis, batch_key)
        if cached is not None:
            return cached

        findings: list[dict[str, Any]] = []
        client, should_close = self._get_http()
        try:
            resp = client.post("https://api.osv.dev/v1/querybatch", json={"queries": queries})
            resp.raise_for_status()
            results = resp.json().get("results", [])

            for dep, res_item in zip(pinnable, results):
                vulns = res_item.get("vulns") or []
                for v_ref in vulns[:5]:
                    vuln_id = v_ref.get("id")
                    if not vuln_id:
                        continue
                    details = self._fetch_vuln_details(client, vuln_id, ttl)
                    findings.append(
                        {
                            "category": "CVE",
                            "severity": details["severity"],
                            "package": dep.name,
                            "version": dep.version or "*",
                            "title": f"{vuln_id}: {details['summary']}",
                            "reference": sanitize_reference_url(f"https://osv.dev/vulnerability/{vuln_id}"),
                        }
                    )
            _cache_set(self.redis, batch_key, findings, ttl)
            return findings
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("OSV.dev query failed (%s); falling back to offline dataset.", exc)
            return self._offline_osv_lookup(pinnable)
        finally:
            if should_close:
                client.close()

    def _offline_osv_lookup(self, deps: list[ParsedDependency]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for dep in deps:
            if not dep.version:
                continue
            for v in _OFFLINE_VULNS.get((dep.ecosystem, dep.name.lower(), dep.version), []):
                findings.append(
                    {
                        "category": "CVE",
                        "severity": v["severity"],
                        "package": dep.name,
                        "version": dep.version,
                        "title": f"{v['id']}: {v['title']}",
                        "reference": v["reference"],
                    }
                )
        return findings

    def _fetch_vuln_details(self, client: Any, vuln_id: str, ttl: int) -> dict[str, str]:
        vkey = _cache_key("osv_vuln", vuln_id)
        cached = _cache_get(self.redis, vkey)
        if cached is not None:
            return cached

        resp = client.get(f"https://api.osv.dev/v1/vulns/{vuln_id}")
        resp.raise_for_status()
        data = resp.json()
        summary = (data.get("summary") or data.get("details") or "Known vulnerability").strip()
        if len(summary) > 160:
            summary = summary[:157] + "..."
        result = {"severity": _extract_osv_severity(data), "summary": summary}
        _cache_set(self.redis, vkey, result, ttl)
        return result

    def check_freshness(self, deps: list[ParsedDependency]) -> list[dict[str, Any]]:
        if self.settings.offline_fallback:
            return self._offline_abandoned_lookup(deps)

        import httpx

        findings: list[dict[str, Any]] = []
        ttl = self.settings.cache_ttl_hours * 2 * 3600
        now = datetime.now(timezone.utc)
        client, should_close = self._get_http()
        try:
            for dep in deps[:80]:
                ckey = _cache_key("freshness", f"{dep.ecosystem}:{dep.name}")
                cached = _cache_get(self.redis, ckey)
                if cached is not None:
                    if cached.get("abandoned"):
                        findings.append(cached["finding"])
                    continue

                info = self._fetch_registry_freshness(client, dep)
                if info is None:
                    continue
                months_stale = (now - info["last_release"]).days / 30.4
                maintainers = info["maintainers"]
                inactive_flag = bool(info.get("inactive"))
                is_abandoned = inactive_flag or months_stale > 24 or (months_stale > 18 and maintainers <= 1)

                reason = (
                    "Package marked Inactive in PyPI trove classifiers"
                    if inactive_flag
                    else f"Package unmaintained for ~{int(months_stale)} months (maintainers: {maintainers})"
                )
                finding = {
                    "category": "ABANDONED",
                    "severity": "MEDIUM",
                    "package": dep.name,
                    "version": dep.version or dep.raw_spec,
                    "title": reason,
                    "reference": sanitize_reference_url(info["url"]),
                }
                _cache_set(
                    self.redis,
                    ckey,
                    {"abandoned": is_abandoned, "finding": finding if is_abandoned else None},
                    ttl,
                )
                if is_abandoned:
                    findings.append(finding)
            return findings
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("Registry freshness lookup failed (%s); using offline hints.", exc)
            return self._offline_abandoned_lookup(deps)
        finally:
            if should_close:
                client.close()

    def _offline_abandoned_lookup(self, deps: list[ParsedDependency]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for dep in deps:
            if (dep.ecosystem, dep.name.lower()) in _OFFLINE_ABANDONED:
                ref = (
                    f"https://pypi.org/project/{dep.name}/"
                    if dep.ecosystem == "PyPI"
                    else f"https://www.npmjs.com/package/{dep.name}"
                )
                findings.append(
                    {
                        "category": "ABANDONED",
                        "severity": "MEDIUM",
                        "package": dep.name,
                        "version": dep.version or dep.raw_spec,
                        "title": "Package unmaintained for >24 months (single-maintainer risk)",
                        "reference": ref,
                    }
                )
        return findings

    def _fetch_registry_freshness(self, client: Any, dep: ParsedDependency) -> dict[str, Any] | None:
        if dep.ecosystem == "PyPI":
            resp = client.get(
                f"https://pypi.org/simple/{dep.name}/",
                headers={"Accept": "application/vnd.pypi.simple.v1+json"},
            )
            if resp.status_code != 200:
                return None
            files = resp.json().get("files", [])
            upload_times = [f.get("upload-time") for f in files if f.get("upload-time")]
            if not upload_times:
                return None
            latest_dt = max(datetime.fromisoformat(ts.replace("Z", "+00:00")) for ts in upload_times)
            meta_resp = client.get(f"https://pypi.org/pypi/{dep.name}/json")
            maintainers = 1
            inactive = False
            if meta_resp.status_code == 200:
                info = meta_resp.json().get("info", {})
                if info.get("maintainer") and info.get("author") and info["maintainer"] != info["author"]:
                    maintainers = 2
                classifiers = info.get("classifiers") or []
                inactive = any("Development Status :: 7 - Inactive" in str(c) for c in classifiers)
            return {
                "last_release": latest_dt,
                "maintainers": maintainers,
                "inactive": inactive,
                "url": f"https://pypi.org/project/{dep.name}/",
            }

        if dep.ecosystem == "npm":
            resp = client.get(f"https://registry.npmjs.org/{dep.name}")
            if resp.status_code != 200:
                return None
            data = resp.json()
            mod_str = data.get("time", {}).get("modified")
            if not mod_str:
                return None
            latest_dt = datetime.fromisoformat(mod_str.replace("Z", "+00:00"))
            maintainers = len(data.get("maintainers") or []) or 1
            return {
                "last_release": latest_dt,
                "maintainers": maintainers,
                "url": f"https://www.npmjs.com/package/{dep.name}",
            }
        return None

    def check_docker_eol(self, images: list[ParsedBaseImage]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for img in images:
            if img.is_latest:
                findings.append(
                    {
                        "category": "BEST_PRACTICE",
                        "severity": "LOW",
                        "package": img.raw_image,
                        "version": img.tag,
                        "title": "Unpinned :latest or missing tag in Dockerfile FROM directive",
                        "reference": "https://docs.docker.com/develop/develop-images/dockerfile_best-practices/",
                    }
                )

        checkable = [img for img in images if not img.is_latest and img.cycle]
        if not checkable:
            return findings

        if self.settings.offline_fallback:
            return findings + self._offline_eol_lookup(checkable)

        import httpx

        today_str = datetime.now(timezone.utc).date().isoformat()
        ttl = 24 * 3600
        client, should_close = self._get_http()
        try:
            for img in checkable:
                ckey = _cache_key("eol", img.product)
                cycles = _cache_get(self.redis, ckey)
                if cycles is None:
                    resp = client.get(f"https://endoflife.date/api/{img.product}.json")
                    if resp.status_code != 200:
                        continue
                    cycles = resp.json()
                    _cache_set(self.redis, ckey, cycles, ttl)

                for entry in cycles:
                    if str(entry.get("cycle")) == str(img.cycle):
                        eol_val = entry.get("eol")
                        is_eol = eol_val is True or (isinstance(eol_val, str) and eol_val <= today_str)
                        if is_eol:
                            findings.append(
                                {
                                    "category": "EOL_IMAGE",
                                    "severity": "HIGH",
                                    "package": img.raw_image,
                                    "version": img.tag,
                                    "title": f"Base image {img.product}:{img.cycle} reached End-of-Life ({eol_val})",
                                    "reference": f"https://endoflife.date/{img.product}",
                                }
                            )
                        break
            return findings
        except (httpx.HTTPError, ValueError) as exc:
            logger.warning("endoflife.date lookup failed (%s); using offline EOL table.", exc)
            return findings + self._offline_eol_lookup(checkable)
        finally:
            if should_close:
                client.close()

    def _offline_eol_lookup(self, images: list[ParsedBaseImage]) -> list[dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        for img in images:
            eol_date = _OFFLINE_EOL.get((img.product, str(img.cycle)))
            if eol_date:
                findings.append(
                    {
                        "category": "EOL_IMAGE",
                        "severity": "HIGH",
                        "package": img.raw_image,
                        "version": img.tag,
                        "title": f"Base image {img.product}:{img.cycle} reached End-of-Life ({eol_date})",
                        "reference": f"https://endoflife.date/{img.product}",
                    }
                )
        return findings

    def fetch_github_manifest(self, url: str) -> tuple[str, str]:
        kind, target = validate_github_url(url)
        client, should_close = self._get_http()
        try:
            if kind == "raw":
                verify_public_dns("raw.githubusercontent.com")
                resp = client.get(target)
                resp.raise_for_status()
                if len(resp.content) > MAX_REMOTE_MANIFEST_BYTES:
                    raise ValueError("Remote manifest exceeds 512 KB size limit.")
                fname = target.rsplit("/", 1)[-1].lower()
                return self._infer_source_type(fname), resp.text

            verify_public_dns("api.github.com")
            repo_resp = client.get(f"https://api.github.com/repos/{target}")
            repo_resp.raise_for_status()
            branch = repo_resp.json().get("default_branch", "main")
            verify_public_dns("raw.githubusercontent.com")
            for candidate, src_type in (
                ("requirements.txt", "requirements"),
                ("pyproject.toml", "pyproject"),
                ("package.json", "package_json"),
                ("Dockerfile", "dockerfile"),
            ):
                raw_url = f"https://raw.githubusercontent.com/{target}/{branch}/{candidate}"
                r = client.get(raw_url)
                if r.status_code == 200 and r.text.strip():
                    if len(r.content) > MAX_REMOTE_MANIFEST_BYTES:
                        raise ValueError("Remote manifest exceeds 512 KB size limit.")
                    return src_type, r.text
            raise ValueError("No requirements.txt, pyproject.toml, package.json, or Dockerfile found in repository root.")
        finally:
            if should_close:
                client.close()

    @staticmethod
    def _infer_source_type(filename: str) -> str:
        if "package.json" in filename:
            return "package_json"
        if "pyproject.toml" in filename:
            return "pyproject"
        if "dockerfile" in filename:
            return "dockerfile"
        return "requirements"

    def scan_manifest(self, source_type: str, manifest_text: str) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        findings: list[dict[str, Any]] = []
        max_pkgs = self.settings.max_manifest_packages

        if source_type in {"requirements", "pyproject"}:
            deps = (
                parse_requirements_txt(manifest_text)
                if source_type == "requirements"
                else parse_pyproject_toml(manifest_text)
            )[:max_pkgs]
            for dep in deps:
                if not dep.pinned:
                    findings.append(
                        {
                            "category": "BEST_PRACTICE",
                            "severity": "LOW",
                            "package": dep.name,
                            "version": dep.raw_spec,
                            "title": "Unpinned Python dependency (missing exact == version)",
                            "reference": "https://pip.pypa.io/en/stable/topics/repeatable-installs/",
                        }
                    )
            findings.extend(self.query_osv_batch(deps))
            findings.extend(self.check_freshness(deps))

        elif source_type == "package_json":
            deps = parse_package_json(manifest_text)[:max_pkgs]
            for dep in deps:
                if not dep.pinned:
                    findings.append(
                        {
                            "category": "BEST_PRACTICE",
                            "severity": "LOW",
                            "package": dep.name,
                            "version": dep.raw_spec,
                            "title": "Unpinned npm version range (^ or ~); prefer lockfile/exact pins",
                            "reference": "https://docs.npmjs.com/cli/v10/configuring-npm/package-lock-json",
                        }
                    )
            findings.extend(self.query_osv_batch(deps))
            findings.extend(self.check_freshness(deps))

        elif source_type == "dockerfile":
            images = parse_dockerfile(manifest_text)[:max_pkgs]
            findings.extend(self.check_docker_eol(images))
        else:
            raise ValueError(f"Unsupported source_type: {source_type}")

        summary = calculate_health_score(findings)
        return findings, summary
