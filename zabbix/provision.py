from __future__ import annotations

import logging
import os
import time
from typing import Any

import httpx

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] zabbix-init: %(message)s",
)
logger = logging.getLogger("depcairn.zabbix_init")

ZABBIX_URL = os.getenv("ZABBIX_API_URL", "http://zabbix-web:8080/api_jsonrpc.php")
ZABBIX_USER = os.getenv("ZABBIX_ADMIN_USER", "Admin")
ZABBIX_PASS = os.getenv("ZABBIX_ADMIN_PASSWORD", "zabbix")


class ZabbixAPI:
    def __init__(self, url: str):
        self.url = url
        self.client = httpx.Client(timeout=10.0)
        self.token: str | None = None
        self._req_id = 0

    def call(self, method: str, params: dict[str, Any] | list[Any]) -> Any:
        self._req_id += 1
        headers = {"Content-Type": "application/json-rpc"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"

        payload = {"jsonrpc": "2.0", "method": method, "params": params, "id": self._req_id}
        resp = self.client.post(self.url, json=payload, headers=headers)
        resp.raise_for_status()
        body = resp.json()
        if "error" in body:
            raise RuntimeError(f"Zabbix API error in {method}: {body['error']}")
        return body["result"]

    def login(self, username: str, password: str) -> None:
        self.token = self.call("user.login", {"username": username, "password": password})


def wait_and_login(api: ZabbixAPI, username: str, password: str, max_attempts: int = 60) -> None:
    for attempt in range(1, max_attempts + 1):
        try:
            version = api.call("apiinfo.version", [])
            api.login(username, password)
            logger.info("Zabbix %s API ready and authenticated with Bearer token.", version)
            return
        except (httpx.HTTPError, RuntimeError, ValueError) as exc:
            logger.info("Waiting for Zabbix API (%d/%d): %s", attempt, max_attempts, exc)
            time.sleep(5)
    raise RuntimeError("Timed out waiting for Zabbix API readiness.")


def ensure_host_group(api: ZabbixAPI, name: str) -> str:
    found = api.call("hostgroup.get", {"filter": {"name": [name]}})
    if found:
        return found[0]["groupid"]
    res = api.call("hostgroup.create", {"name": name})
    return res["groupids"][0]


def get_template_id(api: ZabbixAPI, name: str) -> str | None:
    found = api.call("template.get", {"filter": {"host": [name]}})
    if found:
        return found[0]["templateid"]
    found_by_name = api.call("template.get", {"filter": {"name": [name]}})
    return found_by_name[0]["templateid"] if found_by_name else None


def ensure_host(
    api: ZabbixAPI,
    host: str,
    group_id: str,
    dns: str,
    port: str = "10050",
    template_ids: list[str] | None = None,
) -> tuple[str, str]:
    existing = api.call(
        "host.get",
        {"filter": {"host": [host]}, "selectInterfaces": ["interfaceid"]},
    )
    if existing:
        host_id = existing[0]["hostid"]
        iface_id = existing[0]["interfaces"][0]["interfaceid"]
        return host_id, iface_id

    params: dict[str, Any] = {
        "host": host,
        "groups": [{"groupid": group_id}],
        "interfaces": [
            {
                "type": 1,
                "main": 1,
                "useip": 0,
                "ip": "",
                "dns": dns,
                "port": port,
            }
        ],
    }
    if template_ids:
        params["templates"] = [{"templateid": tid} for tid in template_ids]
    res = api.call("host.create", params)
    host_id = res["hostids"][0]
    created = api.call(
        "host.get",
        {"hostids": [host_id], "selectInterfaces": ["interfaceid"]},
    )
    return host_id, created[0]["interfaces"][0]["interfaceid"]


def ensure_item(api: ZabbixAPI, host_id: str, spec: dict[str, Any]) -> str:
    existing = api.call("item.get", {"hostids": [host_id], "filter": {"key_": [spec["key_"]]}})
    if existing:
        return existing[0]["itemid"]
    payload = {"hostid": host_id, **spec}
    res = api.call("item.create", payload)
    return res["itemids"][0]


def ensure_trigger(api: ZabbixAPI, description: str, expression: str, priority: int) -> None:
    existing = api.call("trigger.get", {"filter": {"description": [description]}})
    if existing:
        return
    api.call(
        "trigger.create",
        {
            "description": description,
            "expression": expression,
            "priority": priority,
        },
    )


def main() -> None:
    api = ZabbixAPI(ZABBIX_URL)
    wait_and_login(api, ZABBIX_USER, ZABBIX_PASS)

    group_id = ensure_host_group(api, "DepCairn")

    docker_tpl = get_template_id(api, "Docker by Zabbix agent 2")
    ensure_host(
        api,
        host="DepCairn-Docker",
        group_id=group_id,
        dns="zabbix-agent2",
        port="10050",
        template_ids=[docker_tpl] if docker_tpl else None,
    )

    app_host_id, iface_id = ensure_host(
        api,
        host="DepCairn-App",
        group_id=group_id,
        dns="nginx",
        port="10050",
    )

    metrics_master_id = ensure_item(
        api,
        app_host_id,
        {
            "name": "DepCairn Metrics JSON",
            "key_": "depcairn.metrics.raw",
            "type": 19,
            "value_type": 4,
            "url": "http://nginx/metrics",
            "delay": "15s",
            "timeout": "5s",
        },
    )

    health_master_id = ensure_item(
        api,
        app_host_id,
        {
            "name": "DepCairn Health JSON",
            "key_": "depcairn.health.raw",
            "type": 19,
            "value_type": 4,
            "url": "http://nginx/health",
            "delay": "15s",
            "timeout": "5s",
            "status_codes": "200,503",
        },
    )

    nginx_master_id = ensure_item(
        api,
        app_host_id,
        {
            "name": "Nginx Stub Status Raw",
            "key_": "nginx.stub_status.raw",
            "type": 19,
            "value_type": 4,
            "url": "http://nginx/nginx_status",
            "delay": "20s",
            "timeout": "5s",
        },
    )

    ensure_item(
        api,
        app_host_id,
        {
            "name": "Nginx Active Connections",
            "key_": "nginx.active_connections",
            "type": 18,
            "master_itemid": nginx_master_id,
            "value_type": 3,
            "preprocessing": [
                {
                    "type": 5,
                    "params": "Active connections:\\s+(\\d+)\n\\1",
                    "error_handler": 0,
                    "error_handler_params": "",
                }
            ],
        },
    )

    dependent_specs = [
        ("DepCairn Queue Length", "depcairn.queue.length", metrics_master_id, 3, "$.queue_length"),
        ("DepCairn Worker Heartbeat Age (s)", "depcairn.worker.heartbeat_age", metrics_master_id, 3, "$.worker_heartbeat_age_sec"),
        ("DepCairn Critical CVEs Total", "depcairn.critical_cves", metrics_master_id, 3, "$.critical_cves_total"),
        ("DepCairn High CVEs Total", "depcairn.high_cves", metrics_master_id, 3, "$.high_cves_total"),
        ("DepCairn EOL Images Total", "depcairn.eol_images", metrics_master_id, 3, "$.eol_images_total"),
        ("DepCairn Average Health Score", "depcairn.avg_health_score", metrics_master_id, 0, "$.avg_health_score"),
        ("DepCairn Health OK (1=up)", "depcairn.health.ok", health_master_id, 3, "$.healthy_int"),
    ]
    for name, key, master_id, val_type, json_path in dependent_specs:
        ensure_item(
            api,
            app_host_id,
            {
                "name": name,
                "key_": key,
                "type": 18,
                "master_itemid": master_id,
                "value_type": val_type,
                "preprocessing": [
                    {
                        "type": 12,
                        "params": json_path,
                        "error_handler": 0,
                        "error_handler_params": "",
                    }
                ],
            },
        )

    simple_checks = [
        ("Nginx HTTP port 80", "net.tcp.service[http,nginx,80]"),
        ("PostgreSQL TCP port 5432", "net.tcp.service[tcp,postgres,5432]"),
        ("Redis TCP port 6379", "net.tcp.service[tcp,redis,6379]"),
    ]
    for name, key in simple_checks:
        ensure_item(
            api,
            app_host_id,
            {
                "name": name,
                "key_": key,
                "type": 3,
                "interfaceid": iface_id,
                "value_type": 3,
                "delay": "20s",
            },
        )

    triggers = [
        ("DepCairn API is DOWN", "last(/DepCairn-App/depcairn.health.ok)=0", 4),
        ("DepCairn Worker heartbeat stale (> 60s)", "last(/DepCairn-App/depcairn.worker.heartbeat_age)>60", 4),
        ("DepCairn Scan queue backlog (> 10 jobs)", "min(/DepCairn-App/depcairn.queue.length,3m)>10", 2),
        ("DepCairn Critical CVE detected (> 0)", "last(/DepCairn-App/depcairn.critical_cves)>0", 4),
        (
            "DepCairn PostgreSQL or Redis unreachable",
            "last(/DepCairn-App/net.tcp.service[tcp,postgres,5432])=0 or last(/DepCairn-App/net.tcp.service[tcp,redis,6379])=0",
            4,
        ),
    ]
    for desc, expr, prio in triggers:
        ensure_trigger(api, desc, expr, prio)

    logger.info("Zabbix provisioning completed successfully (DepCairn-Docker + DepCairn-App + 5 triggers).")


if __name__ == "__main__":
    main()
