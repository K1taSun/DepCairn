import asyncio
import importlib.util
import os
import socket
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if "multipart" not in sys.modules and importlib.util.find_spec("multipart") is None and importlib.util.find_spec("python_multipart") is None:
    fake_mp = types.ModuleType("multipart")
    fake_mp.__version__ = "0.0.20"
    fake_mp_sub = types.ModuleType("multipart.multipart")
    fake_mp_sub.parse_options_header = lambda v: (v, {})
    sys.modules["multipart"] = fake_mp
    sys.modules["multipart.multipart"] = fake_mp_sub

if "jinja2" not in sys.modules and importlib.util.find_spec("jinja2") is None:
    import starlette.templating
    starlette.templating.Jinja2Templates = lambda *args, **kwargs: MagicMock()

from fastapi import HTTPException

from api import app as api_module
from depcairn_core.clients import SupplyChainClient
from depcairn_core.config import Settings, get_settings, read_secret_or_env
from depcairn_core.parsers import ParsedDependency
from depcairn_core.ssrf import (
    sanitize_reference_url,
    validate_github_url,
    verify_public_dns,
)


class TestSecurityControls(unittest.TestCase):
    def test_validate_github_url_blocks_traversal_query_fragment_and_ipv6(self):
        bad_urls = [
            "https://github.com/org/../etc/passwd",
            "https://github.com/org/%2e%2e/repo",
            "https://github.com/org/repo?token=leak",
            "https://github.com/org/repo#frag",
            "https://[::1]/org/repo",
            "https://raw.githubusercontent.com/org/repo/main/../../secret",
            "https://github.com\\evil/repo",
        ]
        for url in bad_urls:
            with self.subTest(url=url), self.assertRaises(ValueError):
                validate_github_url(url)

    def test_verify_public_dns_blocks_private_loopback_and_link_local(self):
        for private_ip in ("127.0.0.1", "10.0.0.5", "169.254.169.254", "::1"):
            fake_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (private_ip, 443))]
            with (
                patch("depcairn_core.ssrf.socket.getaddrinfo", return_value=fake_info),
                self.assertRaises(ValueError),
            ):
                verify_public_dns("github.com")

        public_info = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("140.82.121.4", 443))]
        with patch("depcairn_core.ssrf.socket.getaddrinfo", return_value=public_info):
            verify_public_dns("github.com")

    def test_sanitize_reference_url_blocks_xss_schemes(self):
        self.assertIsNone(sanitize_reference_url("javascript:alert(1)"))
        self.assertIsNone(sanitize_reference_url("data:text/html,<script>alert(1)</script>"))
        self.assertIsNone(sanitize_reference_url("http://osv.dev/vulnerability/GHSA-123"))
        self.assertIsNone(sanitize_reference_url("https://user:pass@osv.dev/x"))
        self.assertEqual(
            sanitize_reference_url("https://osv.dev/vulnerability/GHSA-123"),
            "https://osv.dev/vulnerability/GHSA-123",
        )

    def test_secret_file_loading_and_redis_url_construction(self):
        with tempfile.NamedTemporaryFile("w", delete=False, encoding="utf-8") as tmp:
            tmp.write("super_secret_pw\n")
            secret_path = tmp.name
        try:
            with patch.dict(
                os.environ,
                {
                    "POSTGRES_PASSWORD_FILE": secret_path,
                    "POSTGRES_USER": "depcairn",
                    "POSTGRES_DB": "depcairn",
                    "REDIS_PASSWORD_FILE": secret_path,
                    "DEPCAIRN_API_KEY_FILE": secret_path,
                },
                clear=False,
            ):
                self.assertEqual(read_secret_or_env("POSTGRES_PASSWORD"), "super_secret_pw")
                s = get_settings()
                self.assertIn("super_secret_pw@postgres:5432", s.database_url)
                self.assertIn(":super_secret_pw@redis:6379", s.redis_url)
                self.assertEqual(s.api_key, "super_secret_pw")
        finally:
            os.unlink(secret_path)

    def test_require_api_key_enforces_constant_time_check(self):
        with patch.dict(os.environ, {"DEPCAIRN_API_KEY": "top-secret-key"}):
            with self.assertRaises(HTTPException) as missing_ctx:
                api_module.require_api_key(None)
            self.assertEqual(missing_ctx.exception.status_code, 401)

            with self.assertRaises(HTTPException) as wrong_ctx:
                api_module.require_api_key("wrong-key")
            self.assertEqual(wrong_ctx.exception.status_code, 401)

            api_module.require_api_key("top-secret-key")

    def test_upload_rejects_oversized_payload_with_413(self):
        fake_file = MagicMock()
        async def _big_read(limit):
            return b"a" * (api_module.MAX_UPLOAD_BYTES + 1)
        fake_file.read = _big_read
        fake_file.filename = "requirements.txt"

        with self.assertRaises(HTTPException) as ctx:
            asyncio.run(api_module.api_upload_project(name="big", source_type="requirements", file=fake_file))
        self.assertEqual(ctx.exception.status_code, 413)

    def test_control_chars_rejected_in_project_name(self):
        with self.assertRaises(ValueError):
            api_module.ProjectCreatePayload(
                name="bad\nname",
                source_type="requirements",
                manifest="flask==3.0.0",
            )

    def test_pyproject_accepted_and_pypi_inactive_classifier_flagged(self):
        payload = api_module.ProjectCreatePayload(
            name="pyproj-app",
            source_type="pyproject",
            manifest='[project]\ndependencies = ["flask==3.0.0"]\n',
        )
        self.assertEqual(payload.source_type, "pyproject")

        fake_http = MagicMock()
        simple_resp = MagicMock(status_code=200)
        simple_resp.json.return_value = {"files": [{"upload-time": "2026-10-01T12:00:00Z"}]}
        meta_resp = MagicMock(status_code=200)
        meta_resp.json.return_value = {
            "info": {
                "author": "A",
                "maintainer": "B",
                "classifiers": ["Development Status :: 7 - Inactive"],
            }
        }
        fake_http.get.side_effect = [simple_resp, meta_resp]

        settings = Settings(
            database_url="",
            redis_url="",
            cache_ttl_hours=6,
            offline_fallback=False,
            github_token="",
            max_manifest_packages=300,
            http_timeout_sec=2.0,
        )
        client = SupplyChainClient(settings=settings, http_client=fake_http)
        findings = client.check_freshness(
            [ParsedDependency(ecosystem="PyPI", name="legacy-lib", version="1.0.0", raw_spec="legacy-lib==1.0.0", pinned=True)]
        )
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["category"], "ABANDONED")
        self.assertIn("Inactive", findings[0]["title"])


if __name__ == "__main__":
    unittest.main()
