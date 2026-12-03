import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from depcairn_core.ssrf import validate_github_url


class TestSSRFValidation(unittest.TestCase):
    def test_accepts_public_github_repo_and_raw_urls(self):
        kind, target = validate_github_url("https://github.com/pallets/flask.git")
        self.assertEqual((kind, target), ("repo", "pallets/flask"))

        r_kind, r_target = validate_github_url(
            "https://raw.githubusercontent.com/pallets/flask/main/requirements.txt"
        )
        self.assertEqual(r_kind, "raw")
        self.assertTrue(r_target.startswith("https://raw.githubusercontent.com/"))

    def test_rejects_private_metadata_and_non_https_urls(self):
        bad_urls = [
            "",
            "   ",
            "http://github.com/pallets/flask",
            "http://169.254.169.254/latest/meta-data",
            "https://127.0.0.1/admin",
            "https://localhost:8080/api",
            "https://user:pass@github.com/pallets/flask",
            "https://github.com:444/pallets/flask",
            "https://github.com/only-owner",
            "https://raw.githubusercontent.com/owner/repo/main",
            "https://evil.example.com/requirements.txt",
        ]
        for url in bad_urls:
            with self.subTest(url=url):
                with self.assertRaises(ValueError):
                    validate_github_url(url)


if __name__ == "__main__":
    unittest.main()
