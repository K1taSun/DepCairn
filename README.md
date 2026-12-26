<div align="center">

<img src="docs/banner.svg" alt="DepCairn: kopiec kamieni symbolizujących zależności, jeden z nich pęknięty" width="100%">

# DepCairn

**Self-hosted skaner ryzyka zależności i obrazów bazowych Docker**

Wgraj plik z zależnościami lub podaj repozytorium GitHub, a DepCairn znajdzie znane podatności,<br>
porzucone pakiety i obrazy po zakończeniu wsparcia, po czym wystawi ocenę od A do F.

[![CI](https://github.com/K1taSun/DepCairn/actions/workflows/ci.yml/badge.svg)](https://github.com/K1taSun/DepCairn/actions/workflows/ci.yml)
![Python 3.12](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white)
![FastAPI](https://img.shields.io/badge/FastAPI-0.115-009688?logo=fastapi&logoColor=white)
![PostgreSQL 16](https://img.shields.io/badge/PostgreSQL-16-4169E1?logo=postgresql&logoColor=white)
![Redis 7](https://img.shields.io/badge/Redis-7-DC382D?logo=redis&logoColor=white)
![Docker Compose](https://img.shields.io/badge/Docker-Compose-2496ED?logo=docker&logoColor=white)
![Zabbix 7.0 LTS](https://img.shields.io/badge/Zabbix-7.0_LTS-D40000)
[![Licencja MIT](https://img.shields.io/badge/Licencja-MIT-green)](LICENSE)

[Technologie](#technologie) · [Komponenty](#komponenty-6-logicznych-komponentów) · [Uruchomienie](#uruchomienie-docker-compose) · [Testy](#testy-i-weryfikacja)

</div>

## Co robi DepCairn

- **Skanuje** `requirements.txt`, `pyproject.toml`, `package.json` i `Dockerfile`.
- **Ocenia** projekt w skali 0–100 (`Health Score`) i zapisuje historię skanów z wykresem trendu.
- **Działa w tle:** skany trafiają do kolejki Redis, a przetwarza je osobny worker.
- **Alarmuje** w Zabbix 7.0 LTS, m.in. o krytycznych CVE i zatrzymanym workerze.

## Technologie

| Obszar | Technologie | Zastosowanie |
|---|---|---|
| Język | Python 3.12 | API, worker i konfiguracja Zabbixa |
| Backend | FastAPI 0.115, Uvicorn 0.34, Pydantic 2.10 | REST API, serwer ASGI, walidacja danych |
| Frontend | Jinja2 3.1, HTML, CSS, JavaScript, SVG | Panel WWW bez frameworka JS |
| Baza danych | PostgreSQL 16, psycopg 3.2 | Projekty, skany i znaleziska |
| Kolejka i cache | Redis 7, redis-py 5.2 | Zadania skanowania, cache API, heartbeat workera |
| Klient HTTP i parser | HTTPX 0.28, packaging 24.2 | Zapytania do zewnętrznych API, parsowanie wymagań Pythona |
| Źródła danych | OSV.dev, PyPI, npm, endoflife.date, GitHub | Podatności, metadane pakietów, daty końca wsparcia, pliki repozytoriów |
| Reverse proxy | Nginx 1.27 | Nagłówki bezpieczeństwa, rate limiting, limit uploadu |
| Monitoring | Zabbix 7.0 LTS, Zabbix Agent 2 | Metryki, stan kontenerów, alerty |
| Konteneryzacja | Docker Compose, Docker Swarm | Uruchomienie lokalne i klastrowe |
| Testy i CI | unittest, pytest, Ruff, GitHub Actions | Testy, linting, walidacja Compose |

## Komponenty (6 logicznych komponentów)

| # | Serwis | Obraz / Technologia | Rola |
|---|---|---|---|
| 1 | `nginx` | `nginx:1.27-alpine` | Reverse proxy (`:80`), ścisłe CSP (`script-src 'self'`), limit uploadu `1m`, rate limiting na `/api/`, ograniczone `/metrics` i `/nginx_status` |
| 2 | `api` | `python:3.12-slim` (FastAPI) | Web UI (upload plików, wykres trendu SVG), REST API (opcjonalny `X-API-Key`), SSRF/DNS guard dla GitHub, `/health`, `/metrics`, `read_only` + `non-root` |
| 3 | `worker` | `python:3.12-slim` | Konsument kolejki Redis (`BRPOP`), zapytania OSV.dev / PyPI PEP 691 / npm / endoflife.date, `Health Score`, heartbeat, `read_only` + `non-root` |
| 4 | `redis` | `redis:7-alpine` | Kolejka `depcairn:scan_queue` z uwierzytelnianiem `--requirepass`, DLQ, cache API, klucz żywotności workera (`TTL 45s`) |
| 5 | `postgres` | `postgres:16-alpine` | Relacyjna historia projektów, skanów i znalezisk (`db/init.sql`) w izolowanej sieci `data_internal` (`internal: true`) |
| 6 | `zabbix-*` | Zabbix 7.0 LTS (`PG + Server + Web + Agent2 + zabbix-init`) | Monitoring kontenerów (`docker.sock`), sprawdzanie portów, odczyt `/metrics` i `/nginx_status` przez HTTP Agent i 5 triggerów (jako 1 komponent) |

## Wdrożone zabezpieczenia (Defense in Depth)

- **Sieć i dane:** `postgres` i `redis` działają wyłącznie w sieci `data_internal` (`internal: true`, brak wyjścia do internetu i brak wystawionych portów na hosta); Redis chroniony hasłem (`REDIS_PASSWORD`).
- **Kontenery:** użytkownik `appuser` (UID `10001`), `read_only: true` z `tmpfs` dla `api`, `worker`, `zabbix-init`, `zabbix-agent2`, `cap_drop: [ALL]`, `no-new-privileges:true` i limity `pids_limit` / RAM.
- **Warstwa HTTP i aplikacji:** `server_tokens off`, CSP bez `unsafe-inline` dla skryptów (zewnętrzny `/static/app.js`), `X-Frame-Options: DENY`, `Permissions-Policy`, twardy limit uploadu (`413` powyżej 1 MB), opcjonalna ochrona zapisu `DEPCAIRN_API_KEY` (`hmac.compare_digest`), domyślnie wyłączone `/docs`.
- **Ochrona przed SSRF i XSS:** allowlista `github.com` / `raw.githubusercontent.com` po HTTPS, blokada traversal/query/fragment, weryfikacja publicznego IP po resolucji DNS (`ip.is_global`), limit `512 KB` zdalnego pliku oraz sanitacja linków doradczych `https://`.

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

Testy jednostkowe i bezpieczeństwa (bez Dockera i sieci):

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
