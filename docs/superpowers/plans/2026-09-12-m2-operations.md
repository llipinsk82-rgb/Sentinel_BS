# Sentinel_BS M2 Operations Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Dodać lokalnie egzekwowaną politykę operacji, bezpieczny executor hosta, trwałe jobs oraz audit/redaction dla `exec`, `script_run`, `read`, `edit`, `service` i `git`, bez rozszerzania jeszcze publicznego MCP/panelu.

**Architecture:** Hub tworzy i przechowuje rekord zadania, ale ostateczna decyzja „wolno/nie wolno” zawsze należy do agenta i jego lokalnego snapshotu polityki. Job jest wysyłany przez istniejący WebSocket, agent ACK-uje, wykonuje w ograniczonym executorze i odsyła wynik. Hub utrwala stan/wynik i append-only audit. Agent ma bounded cache wyników po `job_id`, więc replay nie wykonuje zadania drugi raz.

**Tech Stack:** Python 3.12+, asyncio, FastAPI/Uvicorn, websockets, Pydantic v2, PyYAML, SQLite WAL, subprocess asyncio, pytest/pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- Python `>=3.12,<4`.
- Brak inbound management ports na agentach.
- Lokalna polityka agenta jest ostatnią granicą autoryzacji nawet jeśli Hub dispatchuje job.
- Bez shell interpolation dla `exec`: argumenty są listą `argv`, nie stringiem wykonywanym przez shell.
- `script_run` wymaga jawnej capability i jawnie dozwolonego interpretera.
- Path policy musi bronić przed `..` i symlink escape.
- Service actions są strukturalne i ograniczone per unit.
- Git operations są strukturalne; M2 nie daje `push`, `reset --hard`, `clean -fdx` ani arbitralnych git subcommands.
- Proxmox profil nie daje domyślnie `pct destroy`, `qm destroy`, wipe storage ani delete backup.
- Timeout i output limits są wymuszane po stronie agenta niezależnie od wartości z Huba.
- Job cache jest bounded i po duplicate `job_id` zwraca poprzedni wynik bez ponownego wykonania.
- Audit nie przechowuje script/edit content, plaintext secrets, credentials, private keys ani pełnych secret-bearing payloadów.
- M2 nie dodaje publicznego MCP ani panelu WWW.
- TDD: RED → GREEN → pełny regression run → lokalny commit.
- GitHub push dopiero po zielonym zakończeniu całego M2; handoff aktualizowany lokalnie przy checkpointach.

---

## Task 1: Rozszerzony model lokalnej polityki

**Files:**
- Modify: `agent/sentinel_bs_agent/config.py`
- Create: `agent/sentinel_bs_agent/policy.py`
- Test: `tests/test_policy.py`

**Interfaces:**
- `AgentPolicySnapshot`: label, capabilities/hash/revision + `command_rules`, `file_rules`, `service_rules`, `limits`.
- `CommandRule(command, allowed_subcommands | None)`; prosta wartość string oznacza komendę bez ograniczenia subcommand, używaną tylko dla niskiego ryzyka.
- `FileRule(path, access: r|rw)`.
- `ServiceRule(name, unit, actions)`.
- `PolicyLimits(max_timeout_seconds=120, max_output_bytes=65536, max_read_bytes=262144, max_write_bytes=262144, max_parallel_jobs=2, job_cache_size=128)`.
- `LocalPolicy` methods: `authorize_exec(argv)`, `authorize_script(interpreter)`, `authorize_read(path)`, `authorize_write(path)`, `resolve_service(name, action)`, `authorize_git(repo_path, operation)`.

- [x] **Step 1 RED:** test valid schema, invalid access/action/limit, command subcommand allowlist, Proxmox destructive subcommand denial, `..`/symlink escape denial, rw implies read.
- [x] **Step 2:** run `.venv/bin/pytest tests/test_policy.py -q` and confirm expected import/behavior failure.
- [x] **Step 3 GREEN:** implement immutable policy snapshot and canonical hash/revision preserving M1 hot reload behavior.
- [x] **Step 4:** target tests + `./RUN_TESTS.sh` + `git diff --check`.
- [x] **Step 5:** commit `feat: add local operation policy model`.

## Task 2: Bounded executor dla host operations

**Files:**
- Create: `agent/sentinel_bs_agent/executor.py`
- Test: `tests/test_executor.py`

**Interfaces:**
- `OperationRequest(operation: str, args: dict, timeout_seconds: float | None)`.
- `ExecutionResult(status, exit_code, stdout, stderr, truncated, duration_ms, error_code)`.
- `OperationExecutor(policy)` async `execute(request)`.
- Supported operations:
  - `exec`: `{argv: [str, ...]}`, `create_subprocess_exec`, no shell.
  - `script_run`: `{interpreter, content}`, interpreter authorized; content via stdin, never audit args.
  - `read`: `{path, max_bytes?}` bounded binary/text read, UTF-8 replacement.
  - `edit`: `{path, mode: write|append|replace, content, old?}`; atomic write for write/replace; size bound.
  - `service`: `{service, action}` resolved from policy then `systemctl <action> <unit>`.
  - `git`: `{repo_path, action, ...}` fixed actions `status`, `diff`, `log`, `rev-parse`, `add`, `commit`; no push/reset/clean.
- Timeout => `TIMED_OUT`; process group killed; stdout/stderr each bounded under combined max output.

- [x] **Step 1 RED:** exec allow/deny, timeout, truncation, script interpreter deny, read path escape, atomic edit, service mapping, git safe action allow and dangerous action deny.
- [x] **Step 2:** run target tests and confirm failure.
- [x] **Step 3 GREEN:** implement one dispatcher with small focused handlers; no `shell=True`.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: add bounded host operation executor`.

## Task 3: Jobs, protocol i persistent state

**Files:**
- Modify: `shared/sentinel_bs_shared/protocol.py`
- Create: `hub/sentinel_bs_hub/jobs.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Test: `tests/test_jobs.py`

**Interfaces:**
- `JobStatus`: `queued`, `dispatched`, `running`, `success`, `failed`, `timed_out`, `cancelled`.
- Protocol payloads: `JobDispatchPayload(operation,args,timeout_seconds)`, `JobAckPayload(status="running")`, `JobResultPayload(status,exit_code,stdout,stderr,truncated,duration_ms,error_code)`.
- `JobRecord(job_id, host_id, operation, args_summary, status, created_at, updated_at, timeout_seconds, result..., actor, correlation_id)`.
- `JobStore.create`, `get`, `list_recent`, `transition` with legal state transition validation.
- Hub never stores raw secret-bearing args; only sanitized `args_summary`.

- [x] **Step 1 RED:** legal transition chain; invalid transition rejected; SQLite persistence; raw script/edit content absent; protocol roundtrip.
- [x] **Step 2:** run target tests.
- [x] **Step 3 GREEN:** schema migration via `CREATE TABLE IF NOT EXISTS jobs`; UTC ISO timestamps.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: add persistent job state and protocol`.

## Task 4: Audit i redakcja

**Files:**
- Create: `hub/sentinel_bs_hub/audit.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Test: `tests/test_audit.py`

**Interfaces:**
- `AuditEvent(timestamp, actor, host_id, operation, args_summary, job_id, result, duration_ms, correlation_id)`.
- Append-only `audit_events`; brak update/delete API w warstwie aplikacyjnej.
- `safe_args_summary(operation,args)`:
  - `exec`: command basename + argc + SHA-256 canonical argv, bez pełnych args,
  - `script_run`: interpreter + byte length + SHA-256 content, bez content,
  - `edit`: path/mode + byte length + SHA-256 content, bez content/old,
  - `read`: path + requested max,
  - `service`: logical service + action,
  - `git`: repo path + action + count/hash dodatkowych danych.
- `redact_text()` usuwa typowe `password/token/secret/api_key/authorization` values i PEM private-key bodies przed trwałym zapisem result output.

- [x] **Step 1 RED:** append/read, no mutation API, content absent, common secret patterns redacted, private key body redacted.
- [x] **Step 2:** run target tests.
- [x] **Step 3 GREEN:** implement redaction twice-safe (idempotent).
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: add append-only audit redaction`.

## Task 5: Agent job receiver, concurrency i replay cache

**Files:**
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Create: `agent/sentinel_bs_agent/job_runner.py`
- Test: `tests/test_agent_jobs.py`

**Interfaces:**
- `AgentJobRunner(executor, max_parallel, cache_size)`.
- `handle_dispatch(envelope) -> list[Envelope]` produces ACK then RESULT; duplicate `job_id` returns cached RESULT without executor call.
- Semaphore enforces `max_parallel_jobs`.
- Runtime session ma osobny receive loop i maintenance loop (heartbeat/config); WebSocket sends serialize przez `asyncio.Lock`.
- Policy hot reload atomically swaps executor policy for *new* jobs; job już uruchomiony zachowuje snapshot startowy.
- Job result output jest bounded/redacted before send.

- [x] **Step 1 RED:** dispatch ACK+RESULT, duplicate executes once, parallel limit, heartbeat continues during sleeping job, config reload affects next job.
- [x] **Step 2:** run target tests.
- [x] **Step 3 GREEN:** implement receiver/maintenance tasks with deterministic shutdown.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: execute jobs with replay protection`.

## Task 6: Hub JobBroker, dispatch/result i audit lifecycle

**Files:**
- Modify: `hub/sentinel_bs_hub/sessions.py`
- Create: `hub/sentinel_bs_hub/broker.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Test: `tests/test_job_broker.py`

**Interfaces:**
- `JobBroker.submit(host_id, operation, args, actor, timeout_seconds, correlation_id=None) -> JobRecord`.
- Reject offline/disconnected/revoked/disabled host.
- Create `queued`, send `job_dispatch`, transition `dispatched`.
- Hub WebSocket receives `job_ack` -> `running`; `job_result` -> final state + audit event.
- `get(job_id)` and `list_recent(host_id=None)` for later MCP/panel use.
- No automatic retry of mutating jobs.

- [x] **Step 1 RED:** offline reject, dispatch transition, ACK/result lifecycle, audit created, timeout result, duplicate result idempotent.
- [x] **Step 2:** run target tests.
- [x] **Step 3 GREEN:** broker attached to `app.state.jobs`; no public mutating HTTP route in M2.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: broker authenticated host jobs`.

## Task 7: Real M2 integration

**Files:**
- Create: `tests/test_m2_operations_integration.py`

**Acceptance:**
- Real Uvicorn Hub + one real AgentRuntime + temp SQLite + temp filesystem.
- Enrollment, connect, submit via in-process JobBroker.
- PASS: allowed `exec` (`python -c` or `/bin/echo` according to test policy), `read`, `edit`, service resolution mocked only at executor boundary if systemd unavailable, git status in temp repo.
- DENY: command not allowed, path outside allowlist, dangerous git action.
- Replay same job dispatch proves side effect executes once.
- Slow job nie blokuje heartbeat.
- Audit nie zawiera edit/script content ani testowego secret tokenu.

- [x] **Step 1 RED:** real-network integration test.
- [x] **Step 2:** inspect concrete integration failures.
- [x] **Step 3 GREEN:** minimal fixes only for defects proven by test.
- [x] **Step 4:** full suite + compileall + diff check.
- [x] **Step 5:** commit `test: verify M2 operations control plane`.

## Task 8: Profile VPS/Proxmox, operator docs i handoff

**Files:**
- Create: `config/examples/vps.yaml`
- Create: `config/examples/proxmox.yaml`
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`
- Test: `tests/test_example_profiles.py`

**Interfaces:**
- VPS profile demonstruje scoped repo/log paths, wybrane service actions i niskiego ryzyka commands.
- Proxmox profile ma structured rules dla `pct`, `qm`, `pvesh`, `pvesm`; allow status/list/start/reboot/get, brak destroy/wipe/delete.
- Żaden przykład nie zawiera tokenów, host credentials, SSH private keys ani realnych sekretów.

- [x] **Step 1 RED:** parse obu przykładowych profili; Proxmox destructive argv musi być denied; VPS path escape denied.
- [x] **Step 2 GREEN:** dodaj profile i docs.
- [x] **Step 3:** zaktualizuj handoff: zakres M2, wynik testów, następny M3 (stable MCP API + packaging/deploy Hub/Agent).
- [x] **Step 4:** fresh Python 3.12 + 3.13 suite, compileall, diff check, unfinished-marker scan, clean worktree.
- [x] **Step 5:** commit `docs: record Sentinel_BS M2 operations`.

## Self-Review

- Pokrycie design: exec/script/read/edit/service/git, local policy, jobs, duplicate protection, timeout/output limits, audit/redaction, Proxmox profile — pokryte.
- Świadomie poza M2: publiczne MCP, panel, Cloudflare Access, deb/systemd packaging, Docker/Proxmox lifecycle helpers, full active-job reconciliation across process crash.
- Mutating job nie ma automatycznego retry w Hubie.
- Agent nadal jest ostatnią warstwą autoryzacji.
