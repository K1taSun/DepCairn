from __future__ import annotations

import logging
from contextlib import contextmanager
from typing import Any, Iterator

from depcairn_core.config import get_settings

logger = logging.getLogger("depcairn.db")


@contextmanager
def get_conn(database_url: str | None = None) -> Iterator[Any]:
    import psycopg
    from psycopg.rows import dict_row

    dsn = database_url or get_settings().database_url
    conn = psycopg.connect(dsn, row_factory=dict_row)
    try:
        yield conn
        conn.commit()
    except psycopg.Error:
        conn.rollback()
        raise
    finally:
        conn.close()


def check_db_health(database_url: str | None = None) -> bool:
    import psycopg

    try:
        with get_conn(database_url) as conn:
            with conn.cursor() as cur:
                cur.execute("SELECT 1 AS ok")
                row = cur.fetchone()
                return bool(row and row["ok"] == 1)
    except psycopg.Error as exc:
        logger.warning("Database health check failed: %s", exc)
        return False


def create_project_and_scan(
    name: str,
    source_type: str,
    source_ref: str | None,
    manifest: str,
    database_url: str | None = None,
) -> tuple[int, int]:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO projects (name, source_type, source_ref, manifest)
                VALUES (%s, %s, %s, %s)
                RETURNING id
                """,
                (name, source_type, source_ref, manifest),
            )
            project_id = int(cur.fetchone()["id"])
            cur.execute(
                "INSERT INTO scans (project_id, status) VALUES (%s, 'QUEUED') RETURNING id",
                (project_id,),
            )
            scan_id = int(cur.fetchone()["id"])
            return project_id, scan_id


def enqueue_scan_for_project(project_id: int, database_url: str | None = None) -> int | None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id FROM projects WHERE id = %s", (project_id,))
            if cur.fetchone() is None:
                return None
            cur.execute(
                "INSERT INTO scans (project_id, status) VALUES (%s, 'QUEUED') RETURNING id",
                (project_id,),
            )
            return int(cur.fetchone()["id"])


def delete_project(project_id: int, database_url: str | None = None) -> bool:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM projects WHERE id = %s RETURNING id", (project_id,))
            return cur.fetchone() is not None


def list_projects_with_latest_scan(database_url: str | None = None) -> list[dict[str, Any]]:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT
                    p.id,
                    p.name,
                    p.source_type,
                    p.source_ref,
                    p.created_at,
                    s.id AS latest_scan_id,
                    s.status AS latest_status,
                    s.health_score,
                    s.critical_cnt,
                    s.high_cnt,
                    s.eol_cnt,
                    s.abandoned_cnt,
                    s.finished_at
                FROM projects p
                LEFT JOIN LATERAL (
                    SELECT *
                    FROM scans s2
                    WHERE s2.project_id = p.id
                    ORDER BY s2.id DESC
                    LIMIT 1
                ) s ON TRUE
                ORDER BY p.id DESC
                """
            )
            return list(cur.fetchall())


def get_project_detail(project_id: int, database_url: str | None = None) -> dict[str, Any] | None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM projects WHERE id = %s", (project_id,))
            project = cur.fetchone()
            if project is None:
                return None

            cur.execute(
                "SELECT * FROM scans WHERE project_id = %s ORDER BY id DESC LIMIT 15",
                (project_id,),
            )
            scans = list(cur.fetchall())

            findings: list[dict[str, Any]] = []
            if scans:
                latest_scan_id = scans[0]["id"]
                cur.execute(
                    """
                    SELECT * FROM findings
                    WHERE scan_id = %s
                    ORDER BY
                        CASE severity
                            WHEN 'CRITICAL' THEN 1
                            WHEN 'HIGH' THEN 2
                            WHEN 'MEDIUM' THEN 3
                            ELSE 4
                        END,
                        id ASC
                    """,
                    (latest_scan_id,),
                )
                findings = list(cur.fetchall())

            return {"project": dict(project), "scans": scans, "findings": findings}


def get_scan_job(scan_id: int, database_url: str | None = None) -> dict[str, Any] | None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.id AS scan_id, s.project_id, p.source_type, p.manifest
                FROM scans s
                JOIN projects p ON p.id = s.project_id
                WHERE s.id = %s
                """,
                (scan_id,),
            )
            row = cur.fetchone()
            return dict(row) if row else None


def mark_scan_running(scan_id: int, database_url: str | None = None) -> None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                "UPDATE scans SET status = 'RUNNING', started_at = NOW() WHERE id = %s",
                (scan_id,),
            )


def complete_scan(
    scan_id: int,
    summary: dict[str, Any],
    findings: list[dict[str, Any]],
    database_url: str | None = None,
) -> None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET status = 'DONE',
                    health_score = %s,
                    critical_cnt = %s,
                    high_cnt = %s,
                    eol_cnt = %s,
                    abandoned_cnt = %s,
                    finished_at = NOW()
                WHERE id = %s
                """,
                (
                    summary["health_score"],
                    summary["critical_cnt"],
                    summary["high_cnt"],
                    summary["eol_cnt"],
                    summary["abandoned_cnt"],
                    scan_id,
                ),
            )
            if findings:
                cur.executemany(
                    """
                    INSERT INTO findings (scan_id, category, severity, package, version, title, reference)
                    VALUES (%s, %s, %s, %s, %s, %s, %s)
                    """,
                    [
                        (
                            scan_id,
                            item["category"],
                            item["severity"],
                            item["package"],
                            item.get("version"),
                            item["title"],
                            item.get("reference"),
                        )
                        for item in findings
                    ],
                )


def mark_scan_failed(scan_id: int, error_message: str, database_url: str | None = None) -> None:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                UPDATE scans
                SET status = 'FAILED',
                    error_message = %s,
                    finished_at = NOW()
                WHERE id = %s
                """,
                (error_message[:500], scan_id),
            )


def get_metrics_snapshot(database_url: str | None = None) -> dict[str, Any]:
    with get_conn(database_url) as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS cnt FROM projects")
            projects_total = int(cur.fetchone()["cnt"])

            cur.execute("SELECT COUNT(*) AS cnt FROM scans")
            scans_total = int(cur.fetchone()["cnt"])

            cur.execute(
                """
                SELECT
                    COALESCE(SUM(s.critical_cnt), 0) AS critical_cves_total,
                    COALESCE(SUM(s.high_cnt), 0) AS high_cves_total,
                    COALESCE(SUM(s.eol_cnt), 0) AS eol_images_total,
                    COALESCE(SUM(s.abandoned_cnt), 0) AS abandoned_packages_total,
                    COALESCE(ROUND(AVG(s.health_score)::numeric, 1), 100.0) AS avg_health_score
                FROM projects p
                JOIN LATERAL (
                    SELECT *
                    FROM scans s2
                    WHERE s2.project_id = p.id AND s2.status = 'DONE'
                    ORDER BY s2.id DESC
                    LIMIT 1
                ) s ON TRUE
                """
            )
            agg = cur.fetchone()
            return {
                "projects_total": projects_total,
                "scans_total": scans_total,
                "critical_cves_total": int(agg["critical_cves_total"]),
                "high_cves_total": int(agg["high_cves_total"]),
                "eol_images_total": int(agg["eol_images_total"]),
                "abandoned_packages_total": int(agg["abandoned_packages_total"]),
                "avg_health_score": float(agg["avg_health_score"]),
            }
