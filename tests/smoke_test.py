from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost"


def _req(method: str, path: str, body: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Content-Type": "application/json"} if body is not None else {}
    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        return err.code, json.loads(raw) if raw.startswith("{") else {"raw": raw}


def main() -> None:
    code, health = _req("GET", "/health")
    assert code == 200 and health.get("healthy_int") == 1, f"/health failed: {code} {health}"
    print("OK /health:", health)

    code, ssrf_resp = _req(
        "POST",
        "/api/projects",
        {
            "name": "ssrf-probe",
            "source_type": "github",
            "github_url": "http://169.254.169.254/latest/meta-data",
        },
    )
    assert code == 400, f"Expected HTTP 400 for SSRF probe, got {code}: {ssrf_resp}"
    print("OK SSRF guard rejected metadata IP with HTTP 400")

    code, seed = _req("POST", "/api/demo/seed", {})
    assert code == 202 and seed.get("seeded", 0) >= 3, f"Demo seed failed: {code} {seed}"
    print("OK Demo seed queued:", seed)

    metrics: dict = {}
    for _ in range(15):
        time.sleep(2)
        code, metrics = _req("GET", "/metrics")
        if code == 200 and metrics.get("queue_length") == 0 and metrics.get("critical_cves_total", 0) > 0:
            break

    assert code == 200, f"/metrics failed: {code}"
    assert metrics.get("projects_total", 0) >= 3, f"Unexpected projects_total: {metrics}"
    assert metrics.get("critical_cves_total", 0) > 0, f"Expected critical CVEs > 0: {metrics}"
    assert metrics.get("eol_images_total", 0) > 0, f"Expected EOL images > 0: {metrics}"
    print("OK /metrics:", metrics)


if __name__ == "__main__":
    main()
