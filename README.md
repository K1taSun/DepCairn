# DepCairn

Self-hosted skaner ryzyka zależności (`requirements.txt`, `package.json`) oraz obrazów bazowych `Dockerfile` z asynchroniczną kolejką zadań, bazą historii skanów i monitoringiem wielokontenerowym w Zabbix 7.0 LTS.

## Komponenty (6 logicznych komponentów)

| # | Serwis | Obraz / Technologia | Rola |
|---|---|---|---|
| 1 | `nginx` | `nginx:1.27-alpine` | Reverse proxy (`:80`), nagłówki bezpieczeństwa, limit uploadu `1m`, rate limiting na `/api/projects`, `/nginx_status` |
| 2 | `api` | `python:3.12-slim` (FastAPI) | Web UI, REST API, pobieranie manifestów z GitHub (ochrona SSRF), `/health`, `/metrics` |
| 3 | `worker` | `python:3.12-slim` | Konsument kolejki Redis (`BRPOP`), zapytania OSV.dev / PyPI PEP 691 / npm / endoflife.date, `Health Score`, heartbeat |
| 4 | `redis` | `redis:7-alpine` | Kolejka `depcairn:scan_queue`, DLQ (`depcairn:dlq`), cache API, klucz żywotności workera (`TTL 45s`) |
| 5 | `postgres` | `postgres:16-alpine` | Relacyjna historia projektów, skanów i znalezisk (`db/init.sql`) |
| 6 | `zabbix-*` | Zabbix 7.0 LTS (`PG + Server + Web + Agent2 + zabbix-init`) | Monitoring kontenerów (`docker.sock`), sprawdzanie portów, odczyt `/metrics` przez HTTP Agent i 5 triggerów (jako 1 komponent) |

## Uruchomienie (Docker Compose)

```powershell
cd DepCairn
copy .env.example .env
docker compose up -d --build
```

- **DepCairn Web UI:** `http://localhost` (lub port z `HTTP_PORT` w `.env`)
- **Zabbix 7.0 Web UI:** `http://localhost:8080` (domyślnie `Admin` / `zabbix`)

Wariant klastrowy dla Docker Swarm znajduje się w `stack.yml` (`docker stack deploy -c stack.yml depcairn`).

## Testy i weryfikacja

Testy jednostkowe (bez Dockera i sieci):

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

Test integracyjny na działającym stosie:

```powershell
python tests/smoke_test.py
```

## Scenariusz awarii (Chaos Demo w Zabbix)

1. W panelu DepCairn kliknij **Run Demo Scan (3 Samples)** — w Zabbix → *Monitoring → Problems* pojawi się alert `DepCairn Critical CVE detected (> 0)`.
2. Zatrzymaj workera: `docker stop depcairn-worker` — po ok. 60 s Zabbix podniesie alert `DepCairn Worker heartbeat stale (> 60s)`.
3. Uruchom ponownie: `docker start depcairn-worker` — worker wznowi odświeżanie klucza `depcairn:worker:heartbeat`, a problem w Zabbixie przejdzie w stan *Resolved*.
