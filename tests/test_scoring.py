import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from depcairn_core.scoring import calculate_health_score, grade_for_score


class TestScoring(unittest.TestCase):
    def test_clean_project_gets_100_grade_a(self):
        res = calculate_health_score([])
        self.assertEqual(res["health_score"], 100)
        self.assertEqual(res["grade"], "A")
        self.assertEqual(res["critical_cnt"], 0)

    def test_mixed_findings_exact_deduction(self):
        findings = [
            {"category": "CVE", "severity": "CRITICAL"},
            {"category": "CVE", "severity": "CRITICAL"},
            {"category": "CVE", "severity": "HIGH"},
            {"category": "EOL_IMAGE", "severity": "HIGH"},
            {"category": "ABANDONED", "severity": "MEDIUM"},
        ]
        res = calculate_health_score(findings)
        self.assertEqual(res["health_score"], 23)
        self.assertEqual(res["grade"], "F")
        self.assertEqual(res["critical_cnt"], 2)
        self.assertEqual(res["high_cnt"], 1)
        self.assertEqual(res["eol_cnt"], 1)
        self.assertEqual(res["abandoned_cnt"], 1)

    def test_score_is_floored_at_zero(self):
        findings = [{"category": "CVE", "severity": "CRITICAL"} for _ in range(6)]
        res = calculate_health_score(findings)
        self.assertEqual(res["health_score"], 0)
        self.assertEqual(res["grade"], "F")

    def test_grade_boundaries(self):
        self.assertEqual(grade_for_score(90), "A")
        self.assertEqual(grade_for_score(89), "B")
        self.assertEqual(grade_for_score(75), "B")
        self.assertEqual(grade_for_score(74), "C")
        self.assertEqual(grade_for_score(55), "C")
        self.assertEqual(grade_for_score(54), "D")
        self.assertEqual(grade_for_score(30), "D")
        self.assertEqual(grade_for_score(29), "F")


if __name__ == "__main__":
    unittest.main()
