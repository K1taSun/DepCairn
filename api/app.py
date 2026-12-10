from __future__ import annotations

import hmac
import logging
import re
import time
from pathlib import Path
from typing import Literal

from fastapi import (
    Depends,
    FastAPI,
    File,
    Form,
    Header,
    HTTPException,
    Request,
    UploadFile,
    status,
)
from fastapi.responses import HTMLResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field, field_validator

from depcairn_core.clients import SupplyChainClient
from depcairn_core.config import get_settings
from depcairn_core.db import (
    check_db_health,
    create_project_and_scan,
    delete_project,
    enqueue_scan_for_project,
    get_metrics_snapshot,
    get_project_detail,
    list_projects_with_latest_scan,
)
from depcairn_core.scoring import grade_for_score

logger = logging.getLogger("depcairn.api")

BASE_DIR = Path(__file__).resolve().parent
SAMPLES_DIR = BASE_DIR.parent / "samples"

_settings = get_settings()
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f]")
MAX_UPLOAD_BYTES = 1_048_576

app = FastAPI(
    title="DepCairn",
    version="1.0.0",
    docs_url="/docs" if _settings.enable_docs else None,
    redoc_url="/redoc" if _settings.enable_docs else None,
    openapi_url="/openapi.json" if _settings.enable_docs else None,
)
app.mount("/static", StaticFiles(directory=str(BASE_DIR / "static")), name="static")
templates = Jinja2Templates(directory=str(BASE_DIR / "templates"))


@app.exception_handler(Exception)
async def _unhandled_exception_handler(_request: Request, exc: Exception):
    logger.exception("Unhandled error during request: %s", exc)
    return JSONResponse(status_code=500, content={"detail": "Internal server error"})


def require_api_key(x_api_key: str | None = Header(default=None, alias="X-API-Key")) -> None:
    expected = get_settings().api_key
    if not expected:
        return
    if not x_api_key or not hmac.compare_digest(x_api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing X-API-Key header.",
        )


class ProjectCreatePayload(BaseModel):
    name: str = Field(..., min_length=1, max_length=120)
    source_type: Literal["requirements", "pyproject", "package_json", "dockerfile", "github"]
    manifest: str = Field("", max_length=200_000)
    github_url: str = Field("", max_length=500)

    @field_validator("name")
    @classmethod
    def _reject_control_chars(cls, v: str) -> str:
        cleaned = v.strip()
        if not cleaned or _CONTROL_CHARS_RE.search(cleaned):
            raise ValueError("Project name contains invalid control characters or is empty.")
        return cleaned


def _get_redis():
    import redis

    return redis.Redis.from_url(get_settings().redis_url, decode_responses=True, socket_timeout=2.0)


def _push_scan_job(scan_id: int) -> None:
    r = _get_redis()
    r.lpush("depcairn:scan_queue", str(scan_id))


def _read_redis_telemetry() -> dict[str, int | bool]:
    import redis

    try:
        r = _get_redis()
        r.ping()
        q_len = int(r.llen("depcairn:scan_queue"))
        hb_raw = r.get("depcairn:worker:heartbeat")
        hb_age = 999 if hb_raw is None else max(0, int(time.time() - float(hb_raw)))
        return {"redis_ok": True, "queue_length": q_len, "worker_heartbeat_age_sec": hb_age}
    except (redis.RedisError, ValueError) as exc:
        logger.warning("Redis telemetry read failed: %s", exc)
        return {"redis_ok": False, "queue_length": -1, "worker_heartbeat_age_sec": 999}


def _safe_redis_or_none():
    import redis

    try:
        r = _get_redis()
        r.ping()
        return r
    except redis.RedisError:
        return None


@app.get("/", response_class=HTMLResponse)
def dashboard(request: Request):
    projects = list_projects_with_latest_scan()
    for p in projects:
        score = p.get("health_score")
        p["grade"] = grade_for_score(int(score)) if score is not None else "-"
    metrics_data = get_metrics_snapshot()
    telemetry = _read_redis_telemetry()
    return templates.TemplateResponse(
        request,
        "index.html",
        {"projects": projects, "metrics": metrics_data, "telemetry": telemetry},
    )


@app.get("/projects/{project_id}", response_class=HTMLResponse)
def project_detail_page(request: Request, project_id: int):
    detail = get_project_detail(project_id)
    if detail is None:
        raise HTTPException(status_code=404, detail="Project not found")
    scans = detail["scans"]
    latest_scan = scans[0] if scans else None
    grade = (
        grade_for_score(int(latest_scan["health_score"]))
        if latest_scan and latest_scan["health_score"] is not None
        else "-"
    )

    done_scans = [s for s in reversed(scans[:10]) if s.get("health_score") is not None]
    chart_points: list[dict[str, object]] = []
    if done_scans:
        n = len(done_scans)
        for idx, s in enumerate(done_scans):
            x = 40 if n == 1 else int(40 + (idx * 520) / (n - 1))
            score = max(0, min(100, int(s["health_score"])))
            y = int(110 - (score * 90) / 100)
            chart_points.append({"x": x, "y": y, "score": score, "scan_id": s["id"]})
    polyline_points = " ".join(f"{pt['x']},{pt['y']}" for pt in chart_points)

    return templates.TemplateResponse(
        request,
        "project.html",
        {
            "project": detail["project"],
            "scans": scans,
            "latest_scan": latest_scan,
            "findings": detail["findings"],
            "grade": grade,
            "chart_points": chart_points,
            "polyline_points": polyline_points,
        },
    )


@app.post("/api/projects", status_code=status.HTTP_202_ACCEPTED)
def api_create_project(payload: ProjectCreatePayload, _auth: None = Depends(require_api_key)):
    source_type = payload.source_type
    source_ref: str | None = None
    manifest_text = payload.manifest.strip()

    if source_type == "github":
        import httpx

        try:
            client = SupplyChainClient(redis_client=_safe_redis_or_none())
            inferred_type, fetched = client.fetch_github_manifest(payload.github_url)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        except httpx.HTTPError as exc:
            logger.warning("GitHub fetch failed for %s: %s", payload.github_url, exc)
            raise HTTPException(status_code=502, detail="Could not fetch manifest from GitHub.") from exc
        source_type = inferred_type
        source_ref = payload.github_url.strip()
        manifest_text = fetched
    elif not manifest_text:
        raise HTTPException(status_code=400, detail="Manifest content cannot be empty.")

    project_id, scan_id = create_project_and_scan(
        name=payload.name.strip(),
        source_type=source_type,
        source_ref=source_ref,
        manifest=manifest_text,
    )
    _push_scan_job(scan_id)
    return {"project_id": project_id, "scan_id": scan_id, "status": "QUEUED"}


@app.post("/api/projects/upload", status_code=status.HTTP_202_ACCEPTED)
async def api_upload_project(
    name: str = Form(...),
    source_type: Literal["requirements", "pyproject", "package_json", "dockerfile"] = Form(...),
    file: UploadFile = File(...),  # noqa: B008
    _auth: None = Depends(require_api_key),
):
    cleaned_name = name.strip()
    if not cleaned_name or _CONTROL_CHARS_RE.search(cleaned_name):
        raise HTTPException(status_code=400, detail="Invalid project name.")
    raw = await file.read(MAX_UPLOAD_BYTES + 1)
    if len(raw) > MAX_UPLOAD_BYTES:
        raise HTTPException(status_code=413, detail="Uploaded file exceeds 1 MB limit.")
    if not raw.strip():
        raise HTTPException(status_code=400, detail="Uploaded file is empty.")
    manifest_text = raw.decode("utf-8", errors="replace")
    project_id, scan_id = create_project_and_scan(
        name=cleaned_name,
        source_type=source_type,
        source_ref=file.filename,
        manifest=manifest_text,
    )
    _push_scan_job(scan_id)
    return {"project_id": project_id, "scan_id": scan_id, "status": "QUEUED"}


@app.post("/api/projects/{project_id}/scan", status_code=status.HTTP_202_ACCEPTED)
def api_rescan_project(project_id: int, _auth: None = Depends(require_api_key)):
    scan_id = enqueue_scan_for_project(project_id)
    if scan_id is None:
        raise HTTPException(status_code=404, detail="Project not found")
    _push_scan_job(scan_id)
    return {"project_id": project_id, "scan_id": scan_id, "status": "QUEUED"}


@app.post("/api/demo/seed", status_code=status.HTTP_202_ACCEPTED)
def api_demo_seed(_auth: None = Depends(require_api_key)):
    demo_specs = [
        ("Demo Python Service (CVE + EOL)", "requirements", "vulnerable-requirements.txt"),
        ("Demo Node Frontend (npm CVEs)", "package_json", "vulnerable-package.json"),
        ("Demo Legacy Container (EOL Base)", "dockerfile", "legacy-Dockerfile"),
    ]
    created: list[dict[str, int]] = []
    for name, source_type, filename in demo_specs:
        sample_path = SAMPLES_DIR / filename
        if not sample_path.exists():
            continue
        manifest = sample_path.read_text(encoding="utf-8")
        project_id, scan_id = create_project_and_scan(
            name=name,
            source_type=source_type,
            source_ref=f"samples/{filename}",
            manifest=manifest,
        )
        _push_scan_job(scan_id)
        created.append({"project_id": project_id, "scan_id": scan_id})
    return {"seeded": len(created), "jobs": created}


@app.delete("/api/projects/{project_id}", status_code=status.HTTP_204_NO_CONTENT)
def api_delete_project(project_id: int, _auth: None = Depends(require_api_key)):
    if not delete_project(project_id):
        raise HTTPException(status_code=404, detail="Project not found")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@app.get("/health")
def health():
    db_ok = check_db_health()
    telemetry = _read_redis_telemetry()
    redis_ok = bool(telemetry["redis_ok"])
    overall_ok = db_ok and redis_ok
    payload = {
        "status": "ok" if overall_ok else "degraded",
        "healthy_int": 1 if overall_ok else 0,
        "postgres": "up" if db_ok else "down",
        "redis": "up" if redis_ok else "down",
        "worker_heartbeat_age_sec": telemetry["worker_heartbeat_age_sec"],
    }
    return JSONResponse(
        content=payload,
        status_code=status.HTTP_200_OK if overall_ok else status.HTTP_503_SERVICE_UNAVAILABLE,
    )


@app.get("/metrics")
def metrics():
    db_metrics = get_metrics_snapshot()
    telemetry = _read_redis_telemetry()
    return {
        "status": "ok" if telemetry["redis_ok"] else "degraded",
        "projects_total": db_metrics["projects_total"],
        "scans_total": db_metrics["scans_total"],
        "queue_length": telemetry["queue_length"],
        "worker_heartbeat_age_sec": telemetry["worker_heartbeat_age_sec"],
        "critical_cves_total": db_metrics["critical_cves_total"],
        "high_cves_total": db_metrics["high_cves_total"],
        "eol_images_total": db_metrics["eol_images_total"],
        "abandoned_packages_total": db_metrics["abandoned_packages_total"],
        "avg_health_score": db_metrics["avg_health_score"],
    }
