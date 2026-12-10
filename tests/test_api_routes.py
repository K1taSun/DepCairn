import importlib.util
import json
import sys
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

if importlib.util.find_spec("multipart") is None and importlib.util.find_spec("python_multipart") is None:
    fake_mp = types.ModuleType("multipart")
    fake_mp.__version__ = "0.0.20"
    fake_mp_sub = types.ModuleType("multipart.multipart")
    fake_mp_sub.parse_options_header = lambda v: (v, {})
    sys.modules["multipart"] = fake_mp
    sys.modules["multipart.multipart"] = fake_mp_sub

if importlib.util.find_spec("jinja2") is None:
    import starlette.templating
    starlette.templating.Jinja2Templates = lambda *args, **kwargs: MagicMock()

if importlib.util.find_spec("httpx") is None:
    fake_httpx = types.ModuleType("httpx")
    fake_httpx.HTTPError = type("HTTPError", (Exception,), {})
    sys.modules["httpx"] = fake_httpx

from fastapi import HTTPException

from api import app as api_module


class TestApiRoutes(unittest.TestCase):
    def test_create_project_rejects_empty_manifest(self):
        payload = api_module.ProjectCreatePayload(
            name="empty-test",
            source_type="requirements",
            manifest="   ",
        )
        with self.assertRaises(HTTPException) as ctx:
            api_module.api_create_project(payload)
        self.assertEqual(ctx.exception.status_code, 400)

    def test_create_project_rejects_ssrf_github_url(self):
        payload = api_module.ProjectCreatePayload(
            name="ssrf-test",
            source_type="github",
            github_url="http://169.254.169.254/latest/meta-data",
        )
        with (
            patch.object(api_module, "_safe_redis_or_none", return_value=None),
            self.assertRaises(HTTPException) as ctx,
        ):
            api_module.api_create_project(payload)
        self.assertEqual(ctx.exception.status_code, 400)

    def test_health_returns_503_when_db_down(self):
        with (
            patch.object(api_module, "check_db_health", return_value=False),
            patch.object(
                api_module,
                "_read_redis_telemetry",
                return_value={"redis_ok": True, "queue_length": 0, "worker_heartbeat_age_sec": 3},
            ),
        ):
            resp = api_module.health()
        self.assertEqual(resp.status_code, 503)
        body = json.loads(resp.body.decode("utf-8"))
        self.assertEqual(body["healthy_int"], 0)
        self.assertEqual(body["postgres"], "down")

    def test_metrics_aggregates_db_and_redis(self):
        fake_db = {
            "projects_total": 3,
            "scans_total": 5,
            "critical_cves_total": 4,
            "high_cves_total": 2,
            "eol_images_total": 1,
            "abandoned_packages_total": 1,
            "avg_health_score": 62.5,
        }
        fake_tel = {"redis_ok": True, "queue_length": 2, "worker_heartbeat_age_sec": 5}
        with (
            patch.object(api_module, "get_metrics_snapshot", return_value=fake_db),
            patch.object(api_module, "_read_redis_telemetry", return_value=fake_tel),
        ):
            result = api_module.metrics()
        self.assertEqual(result["status"], "ok")
        self.assertEqual(result["queue_length"], 2)
        self.assertEqual(result["critical_cves_total"], 4)


if __name__ == "__main__":
    unittest.main()
