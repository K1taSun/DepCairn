from __future__ import annotations

from collections.abc import Iterable, Mapping

_CVE_PENALTIES = {
    "CRITICAL": 25,
    "HIGH": 12,
    "MEDIUM": 4,
    "LOW": 1,
}

_CATEGORY_PENALTIES = {
    "EOL_IMAGE": 10,
    "ABANDONED": 5,
    "BEST_PRACTICE": 3,
}


def grade_for_score(score: int) -> str:
    if score >= 90:
        return "A"
    if score >= 75:
        return "B"
    if score >= 55:
        return "C"
    if score >= 30:
        return "D"
    return "F"


def calculate_health_score(findings: Iterable[Mapping[str, object]]) -> dict[str, int | str]:
    score = 100
    critical_cnt = 0
    high_cnt = 0
    eol_cnt = 0
    abandoned_cnt = 0

    for item in findings:
        category = str(item.get("category", "")).upper()
        severity = str(item.get("severity", "LOW")).upper()

        if category == "CVE":
            score -= _CVE_PENALTIES.get(severity, 1)
            if severity == "CRITICAL":
                critical_cnt += 1
            elif severity == "HIGH":
                high_cnt += 1
        elif category in _CATEGORY_PENALTIES:
            score -= _CATEGORY_PENALTIES[category]
            if category == "EOL_IMAGE":
                eol_cnt += 1
            elif category == "ABANDONED":
                abandoned_cnt += 1
        else:
            score -= 1

    bounded = max(0, min(100, score))
    return {
        "health_score": bounded,
        "grade": grade_for_score(bounded),
        "critical_cnt": critical_cnt,
        "high_cnt": high_cnt,
        "eol_cnt": eol_cnt,
        "abandoned_cnt": abandoned_cnt,
    }
