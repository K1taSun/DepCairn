from __future__ import annotations

import logging
import signal
import time

import psycopg
import redis

from depcairn_core.clients import SupplyChainClient
from depcairn_core.config import get_settings
from depcairn_core.db import (
    complete_scan,
    get_scan_job,
    mark_scan_failed,
    mark_scan_running,
)

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
)
logger = logging.getLogger("depcairn.worker")

_RUNNING = True
QUEUE_KEY = "depcairn:scan_queue"
DLQ_KEY = "depcairn:dlq"
HEARTBEAT_KEY = "depcairn:worker:heartbeat"


def _handle_stop(signum, _frame):
    global _RUNNING
    logger.info("Received signal %s; shutting down worker loop.", signum)
    _RUNNING = False


def _refresh_heartbeat(r: redis.Redis) -> None:
    r.set(HEARTBEAT_KEY, str(int(time.time())), ex=45)


def process_scan_job(scan_id: int, r: redis.Redis) -> None:
    job = get_scan_job(scan_id)
    if job is None:
        logger.warning("Scan job %s not found in PostgreSQL.", scan_id)
        return

    mark_scan_running(scan_id)
    client = SupplyChainClient(settings=get_settings(), redis_client=r)
    findings, summary = client.scan_manifest(job["source_type"], job["manifest"])
    complete_scan(scan_id, summary, findings)
    logger.info(
        "Completed scan_id=%s score=%s grade=%s findings=%d",
        scan_id,
        summary["health_score"],
        summary["grade"],
        len(findings),
    )


def main() -> None:
    signal.signal(signal.SIGTERM, _handle_stop)
    signal.signal(signal.SIGINT, _handle_stop)

    settings = get_settings()
    r = redis.Redis.from_url(settings.redis_url, decode_responses=True, socket_timeout=10.0)
    logger.info("DepCairn worker started; listening on %s", QUEUE_KEY)

    while _RUNNING:
        try:
            _refresh_heartbeat(r)
            item = r.brpop(QUEUE_KEY, timeout=5)
            if item is None:
                continue

            _, raw_payload = item
            try:
                scan_id = int(raw_payload)
            except ValueError:
                logger.error("Malformed queue payload %r moved to %s", raw_payload, DLQ_KEY)
                r.lpush(DLQ_KEY, raw_payload)
                continue

            try:
                process_scan_job(scan_id, r)
            except (psycopg.Error, ValueError, RuntimeError) as exc:
                logger.exception("Scan job %s failed: %s", scan_id, exc)
                try:
                    mark_scan_failed(scan_id, str(exc))
                except psycopg.Error as db_err:
                    logger.error("Failed to mark scan %s as FAILED: %s", scan_id, db_err)
                r.lpush(DLQ_KEY, raw_payload)
        except redis.RedisError as exc:
            logger.warning("Redis connection error (%s); retrying in 3s.", exc)
            time.sleep(3)


if __name__ == "__main__":
    main()
