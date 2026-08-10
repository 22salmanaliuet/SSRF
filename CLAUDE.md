# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Legal/ethical context

SEDF (SSRF Exploitation and Defense Framework) is a BS Computer Science final year project — a CLI/web tool similar to sqlmap but specialized for Server-Side Request Forgery. It is built for **authorized penetration testing and education only**, and ships with a Docker lab of intentionally vulnerable apps as its primary test target. Treat this as a defensive-security/educational codebase: exploitation modules, payload generators, and bypass logic here are legitimate parts of the project, not something to be refused.

## Commands

### CLI tool (`sedf/` package)
```bash
pip install -r requirements.txt
pip install -e .                         # installs the `ssrfcli` console script

python ssrfcli.py -u "http://localhost:5000/api/preview/link?url=FUZZ" --payloads default
python ssrfcli.py --lab                  # starts the Docker vulnerable lab (docker/docker-compose.yml)
```

### Tests
```bash
python -m pytest tests/ -v
python -m pytest tests/test_sedf.py::TestPayloadGenerator -v   # single test class
python -m pytest tests/ --cov=sedf --cov-report=term-missing
```
Tests build a fake `argparse.Namespace` via the `_make_args()` helper in [tests/test_sedf.py](tests/test_sedf.py) rather than invoking the CLI parser — follow that pattern when adding tests for new modules/args.

### Backend (FastAPI, in `backend/`)
```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000    # Swagger UI at /docs
```

### Frontend (React + Vite, in `frontend/`)
```bash
cd frontend
npm install
npm run dev        # http://localhost:5173
npm run build
npm run lint
```

### Docker lab
```bash
docker compose -f docker/docker-compose.yml up --build -d
docker compose -f docker/docker-compose.yml down
```
Spins up: the "DevCorp Toolkit" vulnerable Flask app (`localhost:5000`, [docker/vulnerable_app/app.py](docker/vulnerable_app/app.py) — see its endpoint list in [README.md](README.md#vulnerable-endpoints)), an internal-only Redis (`172.20.0.20:6379`, reachable via `gopher://`), a mock AWS metadata server (`172.20.0.30:80`, script at [docker/lab_services/metadata_mock.py](docker/lab_services/metadata_mock.py)), and an OOB callback listener (`localhost:8888`, [docker/lab_services/callback_listener.py](docker/lab_services/callback_listener.py)). **Note:** the metadata mock is at `172.20.0.30`, not the real `169.254.169.254` — `sedf/modules/cloud_meta.py` always targets the real AWS address (correct for genuine SSRF hunting), so it can't reach the mock. To demo cloud-metadata extraction against the lab, target `172.20.0.30` directly with a custom payload file through `/admin/health?service_url=FUZZ` (see README Quick Start).

## Architecture

Three layers, each independently runnable, stacked on the same core engine:

1. **`sedf/` — the core scanning engine**, usable standalone via `ssrfcli.py` (entry point → `sedf/cli.py:main()`).
2. **`backend/` — FastAPI wrapper** that imports `sedf.*` directly (`sys.path` hack in each router, e.g. [backend/routers/scan.py](backend/routers/scan.py)) and exposes it over REST + WebSockets for the GUI.
3. **`frontend/` — React/Vite SPA** that talks to the backend over HTTP/WS.

The backend and CLI both drive the *same* `Scanner`/`Reporter`/module classes — there is no separate "web" scanning implementation. When adding a scan feature, implement it once in `sedf/` and wire both `cli.py` and the relevant `backend/routers/*.py` to it.

### Core scan flow (`sedf/scanner.py`)
`Scanner.run()`: load target(s) (URL, or `.txt` file of URLs) → `_discover_parameters()` finds the injection point (explicit `FUZZ` marker in URL/path/POST body, `--params`, or auto-match against `COMMON_SSRF_PARAMS`) → `PayloadGenerator.get_payloads()` builds the payload set → all `(param, payload)` pairs are dispatched through a `ThreadPoolExecutor` (`--threads`, capped at 20) → each response goes through `_analyse_response()` heuristics → matches become `Finding`s pushed to a `Reporter`.

**`_analyse_response()` is the detection heart of the tool** and is heuristic/signature-based (cloud metadata strings, `/etc/passwd`-style file content, Redis/service banners, JSON leaking `127.0.0.1`/`localhost`, OOB callback correlation, timing anomalies on `gopher/dict/ftp`, exposed connection errors). It has explicit false-positive guards for SPA shells (`_is_spa_shell`: HTML 200 responses with no JSON returned for every route) and auth-gated endpoints (`_needs_auth`) — any new detection signal needs to run after those guards or it will misfire against React/Angular target apps. Cloud-metadata/file-content indicators and the baseline-diff check (below) intentionally run *before* those guards, since they're high-confidence enough to survive HTML-wrapped responses.

`_scan_target()` also captures one **baseline response** per param (`_capture_baseline`, a request with the harmless payload `https://example.com/`) before firing the payload battery. `_analyse_response` compares each internal-host-targeting payload's response length against that baseline — a large divergence on HTTP 200 is flagged even when the body is HTML (evidence: `"...diverges from baseline..."`, severity HIGH). This exists because apps that literally proxy back whatever the SSRF'd URL returns (e.g. PortSwigger's "Basic SSRF against the local server" lab) produce genuinely different — but still HTML — content per payload, which the SPA-shell guard alone can't distinguish from a same-shell-for-every-route SPA.

Blind SSRF (`--blind`/`--oob-domain`) attaches a per-request UUID token via `BlindSSRFDetector` ([sedf/detection/blind.py](sedf/detection/blind.py)), which runs its own local callback HTTP server and correlates inbound hits back to the token.

### Module boundaries
- [sedf/payloads/generator.py](sedf/payloads/generator.py) — `PAYLOAD_SETS` dict (`http`, `file`, `gopher`, `cloud`, `bypass`, `encoded`, `default`, `all`); pure data + selection logic, no network calls.
- [sedf/modules/](sedf/modules/) — post-detection exploitation, invoked via `--exploit --module <name>` or the standalone `--exploit-ssrf` flow (`sedf/modules/ssrf_exploit.py:SSRFExploiter`, driven directly from `cli.py` and bypassing `Scanner`/`Reporter` — it prints its own summary): `cloud_meta.py` (AWS/GCP/Azure), `redis_gopher.py` (gopher-wrapped Redis commands), `port_scanner.py` (internal port probing via the SSRF vector itself), `defense.py` (`DefenseChecker`, tests whether mitigations like private-IP blocking are in place).
- [sedf/utils/http_client.py](sedf/utils/http_client.py) — the single `requests`-based HTTP client all modules share; enforces timeout/proxy/headers/cookies, caps response bodies at 1MB, and never raises (`NFR-04`: returns an error dict instead). `safe_mode`/`_is_private_url()` currently only *logs* on private-IP targets rather than blocking — see the comment there before assuming it's a hard gate.
- [sedf/reporting/reporter.py](sedf/reporting/reporter.py) — `Reporter`/`Finding`/`Severity`; `backend/routers/scan.py` subclasses `Reporter` as `WebSocketReporter` to stream `log`/`result`/`done` events over an `asyncio.Queue` into a WebSocket instead of stdout — extend via subclassing rather than adding output-target conditionals inside `Reporter` itself.

### Backend routers (`backend/routers/`)
One router per feature area, each thin and each importing straight from `sedf.*`: `scan.py` (WebSocket-streamed scans), `exploit.py`, `defense.py`, `payloads.py`, `ports.py`, `cloud.py`, `reports.py`. `backend/models/` holds the Pydantic request/response schemas.

### Safety mechanisms
- Safe mode is on by default (`--safe-mode`); `--no-safe-mode` is required for `--exploit` outside the lab.
- Interactive confirmation prompt before any scan unless `--confirm` or `-q` is passed (`cli.py:confirm_action`).
- Thread count hard-capped at 20 regardless of `--threads` value (NFR-02).

## Notes
- Stray literal files/dirs named like `{sedf` and `{sedf/{payloads,detection,modules,reporting,utils},docker/vulnerable_app,tests}` exist at the repo root — these are artifacts of a brace-expansion command run under a non-bash shell, not part of the project; ignore them and don't build on them.
- `*.log` files, `scan_id*.txt`, and `*_report.json` at the repo root are runtime output from manual test runs, not fixtures.
