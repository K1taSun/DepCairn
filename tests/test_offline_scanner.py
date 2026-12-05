import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from depcairn_core.clients import SupplyChainClient
from depcairn_core.config import Settings


class TestOfflineScanner(unittest.TestCase):
    def setUp(self):
        self.settings = Settings(
            database_url="",
            redis_url="",
            cache_ttl_hours=6,
            offline_fallback=True,
            github_token="",
            max_manifest_packages=300,
            http_timeout_sec=2.0,
        )
        self.client = SupplyChainClient(settings=self.settings)
        self.samples_dir = ROOT / "samples"

    def test_vulnerable_requirements_sample(self):
        manifest = (self.samples_dir / "vulnerable-requirements.txt").read_text(encoding="utf-8")
        findings, summary = self.client.scan_manifest("requirements", manifest)
        self.assertGreaterEqual(summary["critical_cnt"], 2)
        self.assertGreaterEqual(summary["abandoned_cnt"], 1)
        self.assertLess(summary["health_score"], 50)
        self.assertTrue(any(f["package"] == "requests" for f in findings))

    def test_vulnerable_package_json_sample(self):
        manifest = (self.samples_dir / "vulnerable-package.json").read_text(encoding="utf-8")
        findings, summary = self.client.scan_manifest("package_json", manifest)
        self.assertGreaterEqual(summary["critical_cnt"], 1)
        self.assertGreaterEqual(summary["high_cnt"], 2)
        self.assertTrue(any(f["package"] == "lodash" for f in findings))

    def test_legacy_dockerfile_sample(self):
        manifest = (self.samples_dir / "legacy-Dockerfile").read_text(encoding="utf-8")
        findings, summary = self.client.scan_manifest("dockerfile", manifest)
        self.assertEqual(summary["eol_cnt"], 2)
        self.assertEqual(summary["health_score"], 80)
        self.assertEqual(len(findings), 2)

    def test_empty_manifest_and_unsupported_type(self):
        findings, summary = self.client.scan_manifest("requirements", "")
        self.assertEqual(findings, [])
        self.assertEqual(summary["health_score"], 100)
        with self.assertRaises(ValueError):
            self.client.scan_manifest("cargo", "")


if __name__ == "__main__":
    unittest.main()
