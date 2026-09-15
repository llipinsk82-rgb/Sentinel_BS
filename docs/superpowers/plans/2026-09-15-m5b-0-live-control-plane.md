# M5B-0 Live Control Plane / Lifeboat Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Preserve Sentinel_BS chat/tool/host continuity across hot policy reload, agent reconnect and controlled Hub restart without durable reconnect queues or automatic replay.

**Architecture:** Keep the existing 10-tool MCP surface and protocol v1. Harden the Hub session registry with opaque generation handles, fail fast while a host is reconnecting/offline, terminalize ambiguous pre-restart jobs transactionally, and make WebSocket liveness settings explicit. Existing M5A agents remain the compatibility floor; M5B-1 Policy Manager builds on this after M5B-0 is GREEN.

**Tech Stack:** Python 3.12/3.13, FastAPI, Starlette WebSocket, Uvicorn, SQLite, pytest/pytest-asyncio, MCP Python client.

**Spec:** `docs/superpowers/specs/2026-09-15-m5b-0-live-control-plane-design.md`

## Global Constraints

- Public MCP surface remains exactly 10 existing tools; no new top-level MCP tool in M5B-0.
- No durable reconnect queue and no automatic replay of ambiguous mutation-capable jobs.
- Durable `host_id` remains the identity key; hostname/label are mutable metadata.
- Compatibility floor is deployed M5A Agent `0.1.0`, protocol version 1.
- `SENTINEL_BS` credentials, raw auth headers, raw script bodies and raw policy material must not enter audit/log output.
- Hub admission requires both durable host status `online` and a current authenticated session.
- Uvicorn WebSocket liveness is explicit: `ws_ping_interval=20.0`, `ws_ping_timeout=20.0`.
- `main` remains at M5A until full M5B-0 release/live acceptance is GREEN.

---

### Task 1: Generation-safe single-active Agent sessions

**Files:**
- Modify: `hub/sentinel_bs_hub/sessions.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Create: `tests/test_sessions.py`
- Modify: `tests/test_authenticated_agent_ws.py`

**Interfaces:**
- Produces: `SessionHandle(generation: int)`.
- Produces: `SessionAlreadyConnected(SessionUnavailable)`.
- Changes: `AgentSessionRegistry.connect(host_id, websocket) -> SessionHandle`.
- Changes: `AgentSessionRegistry.disconnect(host_id, handle) -> bool`.
- Existing `is_connected`, `host_ids`, and `send` remain behavior-compatible.

- [ ] **Step 1: Write RED unit tests for duplicate connect and stale disconnect**

```python
from sentinel_bs_hub.sessions import AgentSessionRegistry, SessionAlreadyConnected


def test_duplicate_connect_is_rejected_and_stale_handle_cannot_disconnect_current() -> None:
    sessions = AgentSessionRegistry()
    first_ws = object()
    second_ws = object()

    first = sessions.connect("host-1", first_ws)
    with pytest.raises(SessionAlreadyConnected):
        sessions.connect("host-1", second_ws)

    assert sessions.is_connected("host-1")
    assert sessions.disconnect("host-1", first) is True

    second = sessions.connect("host-1", second_ws)
    assert sessions.disconnect("host-1", first) is False
    assert sessions.is_connected("host-1")
    assert sessions.disconnect("host-1", second) is True
```

- [ ] **Step 2: Run the focused test and confirm RED**

Run:
```bash
sudo .venv/bin/python -m pytest tests/test_sessions.py -q
```
Expected: FAIL because `SessionHandle`, duplicate rejection and handle-aware disconnect do not exist.

- [ ] **Step 3: Implement opaque generation handles**

In `sessions.py`, use this shape:

```python
@dataclass(frozen=True, slots=True)
class SessionHandle:
    generation: int


class SessionAlreadyConnected(SessionUnavailable):
    pass


@dataclass(slots=True)
class _AgentSession:
    websocket: WebSocket
    send_lock: asyncio.Lock
    handle: SessionHandle


class AgentSessionRegistry:
    def __init__(self) -> None:
        self._sessions: dict[str, _AgentSession] = {}
        self._next_generation = 1

    def connect(self, host_id: str, websocket: WebSocket) -> SessionHandle:
        if host_id in self._sessions:
            raise SessionAlreadyConnected(host_id)
        handle = SessionHandle(self._next_generation)
        self._next_generation += 1
        self._sessions[host_id] = _AgentSession(websocket, asyncio.Lock(), handle)
        return handle

    def disconnect(self, host_id: str, handle: SessionHandle) -> bool:
        session = self._sessions.get(host_id)
        if session is None or session.handle != handle:
            return False
        del self._sessions[host_id]
        return True
```

- [ ] **Step 4: Wire the handle into `/agent/ws` and reject duplicate active sessions**

In `app.py`:

```python
session_handle = None
...
try:
    session_handle = app.state.sessions.connect(connected_host_id, websocket)
except SessionAlreadyConnected:
    await websocket.close(code=1013)
    return
app.state.registry.mark_online(connected_host_id, hello)
...
finally:
    if connected_host_id is not None and session_handle is not None:
        if app.state.sessions.disconnect(connected_host_id, session_handle):
            app.state.registry.mark_reconnecting(connected_host_id)
```

The second valid connection must not change the registered session or durable host state.

- [ ] **Step 5: Add WebSocket integration regression for duplicate connection**

Add a test that opens one authenticated socket, completes HELLO, then attempts a second socket with the same `host_id`/credential and asserts close code `1013`; the first session remains connected and accepts PING/PONG.

- [ ] **Step 6: Run focused GREEN gate**

```bash
sudo .venv/bin/python -m pytest tests/test_sessions.py tests/test_authenticated_agent_ws.py tests/test_hub_agent_ws.py -q
```
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/sessions.py hub/sentinel_bs_hub/app.py tests/test_sessions.py tests/test_authenticated_agent_ws.py
sudo git -c safe.directory=$PWD commit -m "fix: fence agent session lifecycle"
```

---

### Task 2: Fail-fast reconnect/offline dispatch contract

**Files:**
- Modify: `hub/sentinel_bs_hub/broker.py`
- Modify: `hub/sentinel_bs_hub/jobs.py`
- Modify: `hub/sentinel_bs_hub/mcp_tools.py`
- Modify: `tests/test_job_broker.py`
- Modify: `tests/test_mcp_tools.py`

**Interfaces:**
- Produces: `JobDispatchError.code: str` and `JobDispatchError.retryable: bool`.
- Stable availability codes: `unknown_host`, `host_reconnecting`, `host_offline`, `dispatch_failed`.
- `MCPToolService` converts `JobDispatchError` into `MCPToolError(exc.code)` without changing public tool schemas.

- [ ] **Step 1: Write RED broker tests**

Add tests that set durable host status to `RECONNECTING` and `OFFLINE`, call `broker.submit(...)`, then assert:

```python
with pytest.raises(JobDispatchError) as exc_info:
    await broker.submit(...)
assert exc_info.value.code == "host_reconnecting"
assert exc_info.value.retryable is True
assert broker.list_recent(host_id=identity.host_id) == []
```

For offline:

```python
assert exc_info.value.code == "host_offline"
assert exc_info.value.retryable is False
assert broker.list_recent(host_id=identity.host_id) == []
```

Add a send-failure test where the fake session raises after job creation and assert the stored job is terminal `FAILED` with `error_code == "dispatch_failed"`.

- [ ] **Step 2: Run focused tests and confirm RED**

```bash
sudo .venv/bin/python -m pytest tests/test_job_broker.py tests/test_mcp_tools.py -q
```
Expected: FAIL on missing error fields/status-specific behavior and current illegal `QUEUED -> FAILED` send-failure transition.

- [ ] **Step 3: Implement the error object and status checks before job creation**

Use:

```python
class JobDispatchError(RuntimeError):
    def __init__(self, code: str, *, retryable: bool = False) -> None:
        self.code = code
        self.retryable = retryable
        super().__init__(code)
```

Admission order in `submit()`:

```python
host = self.storage.get_host(host_id)
if host is None:
    raise JobDispatchError("unknown_host")
if host.status is HostStatus.RECONNECTING:
    raise JobDispatchError("host_reconnecting", retryable=True)
if host.status is not HostStatus.ONLINE:
    raise JobDispatchError("host_offline")
if not self.sessions.is_connected(host_id):
    raise JobDispatchError("host_reconnecting", retryable=True)
```

Preserve positive-timeout validation. Map send failure to `JobDispatchError("dispatch_failed")` after terminal persistence/audit.

- [ ] **Step 4: Allow terminal failure from a never-delivered queued row**

Change `JobStore._TRANSITIONS[JobStatus.QUEUED]` to include `JobStatus.FAILED`. Do not add replay transitions.

- [ ] **Step 5: Map dispatch errors at MCP service boundary**

```python
try:
    job = await self.jobs.submit(...)
except JobDispatchError as exc:
    raise MCPToolError(exc.code) from exc
```

- [ ] **Step 6: Run focused GREEN gate**

```bash
sudo .venv/bin/python -m pytest tests/test_job_broker.py tests/test_mcp_tools.py -q
```
Expected: PASS.

- [ ] **Step 7: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/broker.py hub/sentinel_bs_hub/jobs.py hub/sentinel_bs_hub/mcp_tools.py tests/test_job_broker.py tests/test_mcp_tools.py
sudo git -c safe.directory=$PWD commit -m "fix: fail fast during host reconnect"
```

---

### Task 3: Crash-atomic Hub restart recovery for ambiguous jobs

**Files:**
- Modify: `hub/sentinel_bs_hub/broker.py`
- Modify: `tests/test_job_broker.py`
- Modify: `tests/test_host_registry.py`

**Interfaces:**
- Produces: `JobBroker._recover_nonfinal_after_restart() -> int` invoked after both jobs and audit tables are initialized.
- Recovery terminal state: `status=failed`, `error_code=hub_restart_outcome_unknown`, `duration_ms=0` when no duration exists.
- State update and recovery audit insert occur in the same SQLite transaction.

- [ ] **Step 1: Write RED recovery test**

Create three durable jobs in states `QUEUED`, `DISPATCHED`, and `RUNNING`, then instantiate a fresh `JobBroker` on the same SQLite file. Assert all three become:

```python
assert recovered.status is JobStatus.FAILED
assert recovered.error_code == "hub_restart_outcome_unknown"
```

Assert one audit event per recovered job with the same `job_id`, `host_id`, `actor`, `correlation_id`, redacted `args_summary`, and `result == "failed"`. Instantiate the broker a second time and assert no additional recovery audit rows are added.

- [ ] **Step 2: Add boot demotion regression**

Persist a host as `ONLINE`, construct a new `HostRegistry(storage)`, and assert the host is `OFFLINE` until a fresh HELLO path marks it online. This locks in the restart admission invariant already present in `_reset_transient_statuses()`.

- [ ] **Step 3: Run focused tests and confirm RED only on recovery behavior**

```bash
sudo .venv/bin/python -m pytest tests/test_job_broker.py tests/test_host_registry.py -q
```
Expected: recovery test FAIL; boot-demotion regression may already PASS and is retained as contract coverage.

- [ ] **Step 4: Implement transactional recovery**

After `self.store.initialize()` and `self.audit.initialize()`, call `_recover_nonfinal_after_restart()`.

Inside one `with self.storage.connect() as connection:` transaction:

```python
rows = connection.execute(
    """
    SELECT job_id, host_id, operation, args_summary_json, actor, correlation_id
    FROM jobs
    WHERE status IN (?, ?, ?)
    ORDER BY created_at, job_id
    """,
    (JobStatus.QUEUED.value, JobStatus.DISPATCHED.value, JobStatus.RUNNING.value),
).fetchall()
```

For each row, issue a compare-and-set update restricted to the same three non-final statuses. If `rowcount == 1`, insert the audit row in the same transaction using the already-redacted `args_summary_json`. Use one captured UTC timestamp for update/audit. Do not call network/session code and do not resend anything.

- [ ] **Step 5: Run focused GREEN gate**

```bash
sudo .venv/bin/python -m pytest tests/test_job_broker.py tests/test_host_registry.py -q
```
Expected: PASS.

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/broker.py tests/test_job_broker.py tests/test_host_registry.py
sudo git -c safe.directory=$PWD commit -m "fix: resolve jobs safely after hub restart"
```

---

### Task 4: Explicit WebSocket liveness contract

**Files:**
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `tests/test_hub_cli.py`
- Modify: `tests/test_panel_integration.py` only if its `uvicorn.run` assertions require the new kwargs.

**Interfaces:**
- Uvicorn is always started with `proxy_headers=False`, `ws_ping_interval=20.0`, `ws_ping_timeout=20.0`.

- [ ] **Step 1: Write RED CLI wiring assertion**

Capture `uvicorn.run` kwargs and assert:

```python
assert kwargs["proxy_headers"] is False
assert kwargs["ws_ping_interval"] == 20.0
assert kwargs["ws_ping_timeout"] == 20.0
```

- [ ] **Step 2: Run focused test and confirm RED**

```bash
sudo .venv/bin/python -m pytest tests/test_hub_cli.py tests/test_panel_integration.py -q
```
Expected: FAIL because the ping settings currently rely on Uvicorn defaults.

- [ ] **Step 3: Add explicit settings**

```python
uvicorn.run(
    create_app(...),
    host=host,
    port=port,
    proxy_headers=False,
    ws_ping_interval=20.0,
    ws_ping_timeout=20.0,
)
```

- [ ] **Step 4: Run focused GREEN gate and commit**

```bash
sudo .venv/bin/python -m pytest tests/test_hub_cli.py tests/test_panel_integration.py -q
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/main.py tests/test_hub_cli.py tests/test_panel_integration.py
sudo git -c safe.directory=$PWD commit -m "fix: bound hub websocket liveness"
```

---

### Task 5: Last-known-good policy and end-to-end continuity regressions

**Files:**
- Modify: `tests/test_agent_runtime.py`
- Modify: `tests/test_m3a_mcp_integration.py`
- Modify: production code only if these tests expose a real defect; any such fix must be minimal and committed separately from unrelated changes.

**Interfaces:**
- No new protocol message or MCP tool.
- A job takes one coherent executor/policy snapshot immediately before execution.
- `CAPABILITIES_UPDATE` occurs only after the new executor policy is installed.

- [ ] **Step 1: Add invalid-config LKG runtime regression**

Start an AgentRuntime with revision 1, then overwrite config with malformed YAML/invalid rule. Keep the same WebSocket alive long enough to receive multiple heartbeats. Assert:

```python
assert config.snapshot is not None
assert config.snapshot.revision == 1
assert updates == [1]
assert heartbeats >= 2
```

No reconnect and no revision increment are allowed.

- [ ] **Step 2: Extend existing MCP integration after agent restart**

The current integration already proves tool names are unchanged across hot reload and agent restart. Add one fresh `host_exec` after `runtime2` is online and wait for `job_get` success. Assert the same original `host_id` and the exact `EXPECTED_TOOLS` set remain.

- [ ] **Step 3: Run focused gate**

```bash
sudo .venv/bin/python -m pytest tests/test_agent_runtime.py tests/test_m3a_mcp_integration.py -q
```
Expected: PASS after any minimal defect fix.

- [ ] **Step 4: Commit regressions/fix**

```bash
sudo git -c safe.directory=$PWD add tests/test_agent_runtime.py tests/test_m3a_mcp_integration.py agent/sentinel_bs_agent hub/sentinel_bs_hub
sudo git -c safe.directory=$PWD commit -m "test: lock live control continuity"
```

Before commit, inspect `git diff --cached --stat`; do not include unrelated generated files or `.venv`.

---

### Task 6: M5B-0 release gate and controlled acceptance

**Files:**
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkboxes as tasks complete.
- No production mutation until all source gates are GREEN.

**Interfaces:**
- Release artifact and deployment flow remain the existing deterministic Sentinel_BS release pipeline.

- [ ] **Step 1: Full Python 3.12 gate**

```bash
sudo .venv/bin/python -m pytest -q
sudo .venv/bin/python -m pip check
sudo .venv/bin/python -m compileall -q shared hub agent tools
sudo git -c safe.directory=$PWD diff --check
```
Expected: all tests PASS; only the two known upstream deprecation warnings are acceptable.

- [ ] **Step 2: Fresh Python 3.13 gate**

Create/reuse ignored `.venv313` from system Python 3.13, install `-c deploy/release-constraints.txt -e '.[dev]'`, then run full pytest, pip check and compileall. Expected: same PASS set.

- [ ] **Step 3: Static/security scans**

Verify no new public MCP tools, no credential/raw-policy logging, no browser mutation routes, no CDN/`|safe` regression, and no placeholder markers. Confirm the only M5B-0 wire contract remains protocol v1.

- [ ] **Step 4: Independent Codex whole-branch review**

Give Codex the approved spec plus `origin/main...HEAD` diff, read-only. Require `BLOCKER / IMPORTANT / MINOR` findings focused on session races, restart recovery atomicity, no replay, error contract, auth, backward compatibility and MCP regression. Fix all BLOCKER/IMPORTANT findings with TDD and rerun 3.12/3.13 gates.

- [ ] **Step 5: Deterministic release x2**

Build twice from exact clean candidate SHA using the known validated portable CPython 3.12 runtime. Require identical archive SHA-256 and manifest SHA-256. Verify fresh extraction manifest and offline install/startup smoke before production.

- [ ] **Step 6: Private-first production rollout**

Backup CT103 Hub state/config first. Deploy the exact verified artifact privately. Acceptance must show: Hub healthy; four enrolled host IDs preserved; exactly 10 MCP tools; agents reconnect without re-enrollment; fresh tool call succeeds; no ERROR/Traceback burst; panel M5A remains healthy.

- [ ] **Step 7: Controlled Hub restart continuity acceptance**

With no destructive work in flight, restart only the Hub service. Verify the already configured MCP integration reconnects to the same URL, returns the same 10 tools and same host IDs, and completes a fresh read-only call without a new enrollment or tool configuration. Do not claim survival of an invocation interrupted by the restart.

- [ ] **Step 8: Final docs/commit/publish**

Update HANDOFF with exact test counts, review result, release hashes, backups, live acceptance and rollback target. Commit/push feature branch only after all gates are GREEN; merge/publish `main` only under the existing controlled milestone policy.
