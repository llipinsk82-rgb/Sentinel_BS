# Sentinel_BS M0 Bootstrap Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Build a reproducible M0 that provides the monorepo skeleton, versioned shared protocol/schema, minimal Hub health/WebSocket endpoint, minimal Agent client, and an integration test proving agent-to-Hub hello/ping works.

**Architecture:** Python 3.12 monorepo with separate `hub`, `agent`, and `shared` packages. The Hub is a FastAPI/ASGI process; the Agent uses an outbound WebSocket client. Protocol messages are Pydantic models in `shared/` so Hub and Agent share one schema. M0 keeps state in memory and does not implement enrollment, auth, policy, jobs, MCP tools, SQLite persistence, or production deploy yet.

**Tech Stack:** Python 3.12, FastAPI, Uvicorn, Pydantic v2, websockets, pytest, pytest-asyncio, httpx.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- Python 3.12.
- Hub and Agent are separate entrypoints but share versioned protocol/schema in `shared/`.
- Agent initiates outbound connections; no inbound management port on managed hosts.
- Hub tool/host model must remain host-agnostic; no per-host code names in protocol APIs.
- No Redis, Kafka, Celery, Kubernetes, SaaS, multi-tenant, billing, or custom RBAC in M0.
- Source of truth is Git; do not make production deployment from uncommitted code.
- Runtime must not depend on GitHub Actions.
- TDD for behavior: failing test first, minimal implementation, rerun, commit.

## File Structure

- `pyproject.toml` — packaging, dependencies, pytest config, console entrypoints.
- `RUN_TESTS.sh` — local deterministic test runner.
- `shared/sentinel_bs_shared/__init__.py` — shared package version surface.
- `shared/sentinel_bs_shared/protocol.py` — protocol constants, message types, Pydantic envelope/payload models.
- `hub/sentinel_bs_hub/__init__.py` — hub package.
- `hub/sentinel_bs_hub/app.py` — FastAPI app factory, health endpoint, agent WebSocket endpoint.
- `hub/sentinel_bs_hub/sessions.py` — in-memory connected-agent session registry for M0.
- `hub/sentinel_bs_hub/main.py` — Uvicorn entrypoint.
- `agent/sentinel_bs_agent/__init__.py` — agent package.
- `agent/sentinel_bs_agent/client.py` — outbound WebSocket hello/ping client.
- `agent/sentinel_bs_agent/main.py` — CLI entrypoint using environment/config defaults.
- `tests/test_protocol.py` — schema/version tests.
- `tests/test_hub_health.py` — Hub health endpoint tests.
- `tests/test_hub_agent_ws.py` — Hub WebSocket hello/ping tests.
- `tests/test_agent_client.py` — Agent client message construction/roundtrip tests.
- `tests/test_m0_integration.py` — live ASGI/Uvicorn integration test with Hub + Agent.

---

### Task 1: Reproducible Python workspace and local test runner

**Files:**
- Create: `pyproject.toml`
- Create: `RUN_TESTS.sh`
- Create: `shared/sentinel_bs_shared/__init__.py`
- Create: `hub/sentinel_bs_hub/__init__.py`
- Create: `agent/sentinel_bs_agent/__init__.py`
- Test: `tests/test_package_imports.py`

**Interfaces:**
- Produces importable packages `sentinel_bs_shared`, `sentinel_bs_hub`, and `sentinel_bs_agent`.
- Produces console scripts `sentinel-bs-hub` and `sentinel-bs-agent` after editable install.

- [ ] **Step 1: Write the failing package-import test**

```python
from importlib import import_module


def test_packages_are_importable() -> None:
    assert import_module("sentinel_bs_shared")
    assert import_module("sentinel_bs_hub")
    assert import_module("sentinel_bs_agent")
```

- [ ] **Step 2: Run the test and verify it fails**

Run: `python3.12 -m pytest tests/test_package_imports.py -q`
Expected: FAIL because packages/project metadata do not exist yet.

- [ ] **Step 3: Add minimal project metadata and package layout**

`pyproject.toml` must declare Python `>=3.12,<4`, runtime deps `fastapi`, `uvicorn[standard]`, `pydantic>=2,<3`, `websockets>=13,<18`; dev deps `pytest`, `pytest-asyncio`, `httpx`; package discovery for `shared/`, `hub/`, `agent/`; scripts `sentinel-bs-hub = sentinel_bs_hub.main:main` and `sentinel-bs-agent = sentinel_bs_agent.main:main`.

`RUN_TESTS.sh`:

```bash
#!/usr/bin/env bash
set -euo pipefail
python -m pytest -q
```

Each `__init__.py` must expose `__version__ = "0.1.0"`.

- [ ] **Step 4: Install editable project and rerun**

Run: `python3.12 -m venv .venv && .venv/bin/pip install -e '.[dev]'`
Run: `.venv/bin/pytest tests/test_package_imports.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add pyproject.toml RUN_TESTS.sh shared hub agent tests/test_package_imports.py
git commit -m "build: bootstrap Sentinel_BS Python workspace"
```

### Task 2: Versioned shared protocol schema

**Files:**
- Create: `shared/sentinel_bs_shared/protocol.py`
- Create: `tests/test_protocol.py`

**Interfaces:**
- Produces `PROTOCOL_VERSION: int = 1`.
- Produces `MessageType` enum values: `hello`, `heartbeat`, `capabilities_update`, `job_dispatch`, `job_ack`, `job_progress`, `job_result`, `error`, `ping`, `pong`.
- Produces generic `Envelope` with `protocol_version`, `message_id`, `message_type`, `host_id`, `timestamp`, optional `job_id`, and dict `payload`.
- Produces `HelloPayload(hostname, agent_version, capabilities, capabilities_hash, config_revision)` and `HeartbeatPayload(status)`.

- [ ] **Step 1: Write failing schema tests**

```python
from sentinel_bs_shared.protocol import Envelope, HelloPayload, MessageType, PROTOCOL_VERSION


def test_hello_envelope_roundtrip() -> None:
    hello = HelloPayload(
        hostname="os1.blackserv.eu",
        agent_version="0.1.0",
        capabilities=["ping"],
        capabilities_hash="abc",
        config_revision=1,
    )
    msg = Envelope.new(MessageType.HELLO, host_id="host-test", payload=hello.model_dump())
    decoded = Envelope.model_validate_json(msg.model_dump_json())
    assert decoded.protocol_version == PROTOCOL_VERSION
    assert decoded.host_id == "host-test"
    assert decoded.message_type is MessageType.HELLO
```

Add tests that reject protocol version `0`, blank `host_id`, and blank `message_id`.

- [ ] **Step 2: Run and verify failure**

Run: `.venv/bin/pytest tests/test_protocol.py -q`
Expected: FAIL because protocol module is missing.

- [ ] **Step 3: Implement minimal schema**

Use timezone-aware UTC timestamps, UUID4 `message_id`, Pydantic field validators for non-empty IDs, and `Envelope.new(...)` as the only message-construction helper needed in M0.

- [ ] **Step 4: Rerun tests**

Run: `.venv/bin/pytest tests/test_protocol.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add shared/sentinel_bs_shared/protocol.py tests/test_protocol.py
git commit -m "feat: add versioned agent hub protocol"
```

### Task 3: Minimal Hub health and in-memory agent session registry

**Files:**
- Create: `hub/sentinel_bs_hub/sessions.py`
- Create: `hub/sentinel_bs_hub/app.py`
- Create: `hub/sentinel_bs_hub/main.py`
- Create: `tests/test_hub_health.py`
- Create: `tests/test_hub_agent_ws.py`

**Interfaces:**
- Produces `create_app() -> FastAPI`.
- Produces GET `/healthz` => JSON `{ "ok": true, "service": "sentinel-bs-hub", "protocol_version": 1 }`.
- Produces WebSocket `/agent/ws` accepting `Envelope` JSON.
- Produces `AgentSessionRegistry` with `connect(host_id, websocket)`, `disconnect(host_id)`, `is_connected(host_id)`, `host_ids()`.
- On `hello`, registry marks host connected and Hub returns `pong` envelope.
- On `ping`, Hub returns `pong` envelope for same host.
- Invalid JSON/protocol closes WebSocket with code `1008`.

- [ ] **Step 1: Write failing health and WebSocket tests**

Use `fastapi.testclient.TestClient` to assert health payload and this flow:

```python
with client.websocket_connect("/agent/ws") as ws:
    ws.send_text(hello.model_dump_json())
    reply = Envelope.model_validate_json(ws.receive_text())
    assert reply.message_type is MessageType.PONG
    assert app.state.sessions.is_connected("host-test")
```

After context exit, assert host is disconnected.

- [ ] **Step 2: Run and verify failure**

Run: `.venv/bin/pytest tests/test_hub_health.py tests/test_hub_agent_ws.py -q`
Expected: FAIL because Hub modules are missing.

- [ ] **Step 3: Implement registry/app/entrypoint**

Keep M0 registry in memory only. WebSocket handler must not persist credentials, perform auth, dispatch shell commands, or introduce M1 concerns.

`main()` runs Uvicorn on `SENTINEL_BS_HUB_HOST` default `127.0.0.1` and `SENTINEL_BS_HUB_PORT` default `8780`.

- [ ] **Step 4: Rerun tests**

Run: `.venv/bin/pytest tests/test_hub_health.py tests/test_hub_agent_ws.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub tests/test_hub_health.py tests/test_hub_agent_ws.py
git commit -m "feat: add minimal Hub health and agent websocket"
```

### Task 4: Minimal outbound Agent client

**Files:**
- Create: `agent/sentinel_bs_agent/client.py`
- Create: `agent/sentinel_bs_agent/main.py`
- Create: `tests/test_agent_client.py`

**Interfaces:**
- Produces `AgentIdentity(host_id, hostname, agent_version="0.1.0")`.
- Produces `AgentClient(identity, hub_ws_url)`.
- Produces `build_hello() -> Envelope` and async `run_once() -> Envelope`.
- `run_once()` opens one outbound WebSocket, sends hello, waits for one Hub reply, validates it, and returns it. Reconnect loop is M1, not M0.

- [ ] **Step 1: Write failing Agent tests**

```python
def test_build_hello_contains_stable_identity() -> None:
    client = AgentClient(AgentIdentity("host-test", "os1.blackserv.eu"), "ws://127.0.0.1:8780/agent/ws")
    msg = client.build_hello()
    assert msg.host_id == "host-test"
    assert msg.message_type is MessageType.HELLO
    assert msg.payload["hostname"] == "os1.blackserv.eu"
```

Also assert capabilities are exactly `['ping']` in M0 and `config_revision == 1`.

- [ ] **Step 2: Run and verify failure**

Run: `.venv/bin/pytest tests/test_agent_client.py -q`
Expected: FAIL because Agent client is missing.

- [ ] **Step 3: Implement minimal Agent client and CLI**

Use `websockets.connect`. `main()` requires `SENTINEL_BS_HOST_ID`; hostname defaults to `socket.getfqdn()`; Hub URL defaults to `ws://127.0.0.1:8780/agent/ws`. Missing host ID exits non-zero with a clear error.

- [ ] **Step 4: Rerun tests**

Run: `.venv/bin/pytest tests/test_agent_client.py -q`
Expected: PASS.

- [ ] **Step 5: Commit**

```bash
git add agent/sentinel_bs_agent tests/test_agent_client.py
git commit -m "feat: add minimal outbound agent client"
```

### Task 5: End-to-end M0 integration test

**Files:**
- Create: `tests/test_m0_integration.py`
- Modify only if test exposes a defect: `hub/sentinel_bs_hub/app.py`, `agent/sentinel_bs_agent/client.py`

**Interfaces:**
- Verifies a real Uvicorn Hub server bound to an ephemeral localhost port and a real `AgentClient.run_once()` exchange.
- Expected result: Agent sends hello, Hub records the connection, Agent receives `pong`, connection closes cleanly.

- [ ] **Step 1: Write failing integration test**

Start Uvicorn in an asyncio background task using a free local TCP port, wait until server is started, invoke `AgentClient.run_once()`, assert `MessageType.PONG`, then stop server in `finally`.

- [ ] **Step 2: Run and verify test fails before any required integration fix**

Run: `.venv/bin/pytest tests/test_m0_integration.py -q`
Expected: initial FAIL is acceptable only for a concrete integration defect; do not weaken assertions.

- [ ] **Step 3: Apply the minimal integration fix if needed**

Change only behavior necessary for the real network roundtrip. Do not add enrollment, auth, reconnect, storage, or MCP code.

- [ ] **Step 4: Run the complete suite and static sanity checks**

Run: `./RUN_TESTS.sh`
Run: `git diff --check`
Expected: all tests PASS; `git diff --check` prints nothing.

- [ ] **Step 5: Commit**

```bash
git add tests/test_m0_integration.py hub agent
git commit -m "test: verify M0 hub agent roundtrip"
```

### Task 6: M0 operator docs and milestone verification

**Files:**
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`

**Interfaces:**
- README documents local setup, Hub start, one-shot Agent start, and test command.
- HANDOFF records branch/commit, M0 scope completed, explicit M1 next step, and the normalized bootstrap SSH map:
  - VM100 os1.blackserv.eu 192.168.0.100 user `debian`
  - VM101 os2.blackserv.eu 192.168.1.100 user `debian`
  - VM102 franek.blackserv.eu 192.168.2.100 user `debian`
  - all three use passwordless sudo and the dedicated Sentinel_BS bootstrap key; private key path/secret material must NOT be committed.

- [ ] **Step 1: Update README with exact local commands**

Document:

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./RUN_TESTS.sh
.venv/bin/sentinel-bs-hub
SENTINEL_BS_HOST_ID=host-dev .venv/bin/sentinel-bs-agent
```

- [ ] **Step 2: Update HANDOFF with verified state and next milestone**

Do not include private keys, tokens, passwords, or identity credentials.

- [ ] **Step 3: Final verification**

Run: `./RUN_TESTS.sh`
Run: `git diff --check`
Run: `git status --short`
Expected: tests PASS, diff check clean, only intended documentation changes before commit.

- [ ] **Step 4: Commit documentation**

```bash
git add README.md docs/HANDOFF.md
git commit -m "docs: record Sentinel_BS M0 bootstrap"
```

- [ ] **Step 5: Push branch and compare with main**

Run: `git push -u origin feature/m0-bootstrap`
Run: `git log --oneline main..HEAD`
Expected: only M0 plan/implementation commits on the feature branch; no unrelated changes.

## Self-Review

- Spec coverage for M0: repo skeleton, local runtime-independent test runner, shared versioned protocol/schema, minimal Hub, minimal outbound Agent ping, Git-reproducible state — covered.
- Explicitly deferred to M1+: enrollment, credentials, reconnect/backoff, persistent registry, heartbeat grace states, dynamic capabilities reload, jobs, policy, audit, MCP, panel, packaging — intentional and consistent with milestone boundaries.
- No placeholders such as TODO/TBD remain.
- Interface names are consistent across tasks (`Envelope`, `MessageType`, `AgentClient`, `create_app`, `AgentSessionRegistry`).
