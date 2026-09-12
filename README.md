# Sentinel_BS

Internal BlackServ host-control plane: one stable Hub plus outbound agents. The design source of truth is `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## M0 bootstrap

M0 provides:

- Python monorepo skeleton for Hub, Agent and shared protocol,
- versioned protocol envelope (`PROTOCOL_VERSION = 1`),
- Hub health endpoint `GET /healthz`,
- Hub agent WebSocket endpoint `/agent/ws`,
- in-memory M0 session registry,
- outbound one-shot Agent hello/ping client,
- real-network Hub ↔ Agent integration test,
- local test runner independent of GitHub Actions.

Enrollment, reconnect/backoff, persistent registry, dynamic capabilities, policy enforcement, jobs, audit, MCP tools, panel and packaging belong to later milestones.

## Local development

Python 3.12+ is required.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./RUN_TESTS.sh
```

Start the Hub:

```bash
.venv/bin/sentinel-bs-hub
```

Run one development Agent handshake against the local Hub:

```bash
SENTINEL_BS_HOST_ID=host-dev .venv/bin/sentinel-bs-agent
```

Defaults:

- Hub HTTP/WebSocket bind: `127.0.0.1:8780`
- Agent Hub URL: `ws://127.0.0.1:8780/agent/ws`
- override with `SENTINEL_BS_HUB_HOST`, `SENTINEL_BS_HUB_PORT`, `SENTINEL_BS_HUB_WS_URL`.

## Test status

M0 is verified on Python 3.12.14 and Python 3.13.5. Run:

```bash
./RUN_TESTS.sh
git diff --check
```
