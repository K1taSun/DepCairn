from __future__ import annotations

import json
import sys
import time
import urllib.error
import urllib.request

BASE_URL = sys.argv[1] if len(sys.argv) > 1 else "http://localhost"


def _req(
    method: str,
    path: str,
    body: dict | bytes | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict]:
    req_headers = dict(headers or {})
    data: bytes | None = None
    if isinstance(body, dict):
        data = json.dumps(body).encode("utf-8")
        req_headers.setdefault("Content-Type", "application/json")
    elif isinstance(body, bytes):
        data = body

    req = urllib.request.Request(f"{BASE_URL}{path}", data=data, headers=req_headers, method=method)
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            raw = resp.read().decode("utf-8")
            return resp.status, json.loads(raw) if raw.strip().startswith("{") else {}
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

    # Multipart upload smoke check + cleanup
    boundary = "----DepCairnSmokeBoundary"
    mp_body = (
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"name\"\r\n\r\nsmoke-upload\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"source_type\"\r\n\r\npyproject\r\n"
        f"--{boundary}\r\nContent-Disposition: form-data; name=\"file\"; filename=\"pyproject.toml\"\r\n"
        f"Content-Type: text/plain\r\n\r\n[project]\ndependencies = [\"jinja2==2.4.1\"]\n\r\n"
        f"--{boundary}--\r\n"
    ).encode("utf-8")
    code, up_resp = _req(
        "POST",
        "/api/projects/upload",
        mp_body,
        {"Content-Type": f"multipart/form-data; boundary={boundary}"},
    )
    assert code == 202 and up_resp.get("project_id"), f"Upload failed: {code} {up_resp}"
    print("OK Multipart pyproject upload:", up_resp)

    # Live GitHub pyproject.toml import check (pallets/flask) + cleanup
    code, gh_resp = _req(
        "POST",
        "/api/projects",
        {
            "name": "smoke-flask-gh",
            "source_type": "github",
            "github_url": "https://github.com/pallets/flask",
        },
    )
    assert code == 202 and gh_resp.get("project_id"), f"GitHub pyproject import failed: {code} {gh_resp}"
    print("OK GitHub pyproject import:", gh_resp)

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

    # Clean up temporary smoke projects
    for tmp_pid in (up_resp["project_id"], gh_resp["project_id"]):
        del_code, _ = _req("DELETE", f"/api/projects/{tmp_pid}")
        assert del_code == 204, f"Cleanup DELETE failed for {tmp_pid}: {del_code}"


if __name__ == "__main__":
    main()
