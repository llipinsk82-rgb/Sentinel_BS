# Sentinel_BS M1 Dynamic Host Plane Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Zbudować trwały, uwierzytelniony host plane: single-use enrollment, per-host identity, SQLite registry, heartbeat/status, reconnect oraz dynamiczne capabilities/config revision bez restartu Huba.

**Architecture:** Hub pozostaje jednym stabilnym FastAPI/ASGI endpointem. Stan hostów i tokenów zapisuje SQLite WAL przez małą warstwę storage; sekrety są przechowywane wyłącznie jako SHA-256 hash losowych tokenów o wysokiej entropii. Agent zapisuje lokalną identity, łączy się outbound WebSocketem z credentialem hosta, wysyła hello/heartbeat/capabilities_update i reconnectuje z backoffem. M1 nie dodaje jeszcze exec/files/services/jobs/MCP/panelu.

**Tech Stack:** Python 3.12+, FastAPI, Uvicorn, Pydantic v2, websockets 13–17, httpx, PyYAML, SQLite stdlib, pytest, pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- Python `>=3.12,<4`.
- Agent inicjuje połączenie outbound; nie otwieramy portu administracyjnego na hostach.
- `host_id` jest trwałym UUID i nie zależy od hostname/IP.
- Enrollment token jest jednorazowy i wygasa; plaintext token nie trafia do DB/logów.
- Każdy host ma indywidualny credential; plaintext credential nie trafia do DB/logów.
- Błędny config agenta nie może ubić procesu ani zastąpić ostatniej poprawnej polityki.
- Dodanie/restart/reload hosta nie zmienia schematu Huba i nie wymaga restartu Huba.
- M1 nie implementuje dowolnego shell exec, operacji plikowych, service control, jobs, audytu mutacji, publicznego MCP ani panelu WWW.
- Runtime nie zależy od GitHub Actions.
- Każda zmiana zachowania: RED → GREEN → pełny regression run → commit lokalny.
- Do GitHub push dopiero po zielonym zakończeniu całego M1; `HANDOFF.md` aktualizowany lokalnie przy checkpointach.

---

## Task 1: SQLite storage i trwały model hosta

**Files:**
- Create: `hub/sentinel_bs_hub/storage.py`
- Create: `hub/sentinel_bs_hub/models.py`
- Test: `tests/test_storage.py`

**Interfaces:**
- `HostStatus`: `online`, `reconnecting`, `offline`, `disabled`, `revoked`.
- `HostRecord(host_id, hostname, label, agent_version, credential_hash, status, last_seen_at, capabilities, capabilities_hash, config_revision)`.
- `SQLiteStorage(path)` z `initialize()`, `create_host(...)`, `get_host(host_id)`, `list_hosts()`, `update_host_runtime(...)`, `set_host_status(...)`.
- SQLite używa `PRAGMA journal_mode=WAL` i `PRAGMA foreign_keys=ON`.

- [x] **Step 1: test RED** — `tests/test_storage.py` tworzy DB w `tmp_path`, wywołuje `initialize()`, zapisuje host i odczytuje identyczny rekord; drugi test sprawdza `PRAGMA journal_mode == wal`.
- [x] **Step 2: uruchom** `.venv/bin/pytest tests/test_storage.py -q`; oczekiwany brak modułu/storage.
- [x] **Step 3: implementacja GREEN** — schema `hosts` z `host_id TEXT PRIMARY KEY`, JSON capabilities, UTC timestamps jako ISO-8601; żadnych plaintext credentials.
- [x] **Step 4: uruchom** `.venv/bin/pytest tests/test_storage.py -q && ./RUN_TESTS.sh`.
- [x] **Step 5: commit** `feat: add persistent host registry storage`.

## Task 2: Single-use enrollment token i per-host credential

**Files:**
- Modify: `hub/sentinel_bs_hub/storage.py`
- Create: `hub/sentinel_bs_hub/enrollment.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Test: `tests/test_enrollment.py`

**Interfaces:**
- `EnrollmentService.create_token(ttl_seconds=600) -> str`.
- `EnrollmentService.enroll(token, hostname, agent_version) -> EnrollmentResult(host_id, credential)`.
- Storage methods: `create_enrollment_token(token_hash, expires_at)`, `consume_enrollment_token(token_hash, now) -> bool` atomowo.
- HTTP `POST /api/enroll` body `{token, hostname, agent_version}`; success `201` => `{host_id, credential}`; invalid/used/expired => `401` bez rozróżniania przyczyny.
- Token/credential: `secrets.token_urlsafe(32)`; DB przechowuje tylko `sha256(value).hexdigest()`.

- [x] **Step 1: test RED** — token działa raz, drugi enroll zwraca 401; DB nie zawiera plaintext tokenu/credentialu; host_id parsuje się jako UUID.
- [x] **Step 2: uruchom** `.venv/bin/pytest tests/test_enrollment.py -q` i potwierdź właściwy FAIL.
- [x] **Step 3: implementacja GREEN** — transakcja `BEGIN IMMEDIATE` przy consume, stały generic error.
- [x] **Step 4: uruchom** test enrollment + pełny suite.
- [x] **Step 5: commit** `feat: add single-use host enrollment`.

## Task 3: Identity agenta zapisywana atomowo i mode 0600

**Files:**
- Create: `agent/sentinel_bs_agent/identity.py`
- Test: `tests/test_agent_identity.py`

**Interfaces:**
- `AgentIdentityFile(host_id, credential)` jako Pydantic model lub dataclass z walidacją non-empty.
- `load_identity(path: Path) -> AgentIdentityFile | None`.
- `save_identity(path: Path, identity)` zapisuje temp w tym samym katalogu, `fsync`, `chmod 0600`, `os.replace`.
- Nie logujemy ani nie implementujemy `repr` zawierającego credential.

- [x] **Step 1: test RED** — roundtrip, permission `0o600`, brak pliku => `None`, niepoprawny JSON => jawny wyjątek bez zawartości sekretu.
- [x] **Step 2: uruchom** `.venv/bin/pytest tests/test_agent_identity.py -q`.
- [x] **Step 3: implementacja GREEN**.
- [x] **Step 4: test + pełny suite**.
- [x] **Step 5: commit** `feat: persist agent identity safely`.

## Task 4: Uwierzytelniony WebSocket i trwały registry runtime

**Files:**
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/sessions.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Test: `tests/test_authenticated_agent_ws.py`

**Interfaces:**
- WebSocket `/agent/ws` wymaga `Authorization: Bearer <credential>`.
- Przed `accept()` lub zaraz po handshake Hub porównuje SHA-256 credentialu z hostem wskazanym w pierwszym `hello`.
- Credential obcego hosta => close `1008`.
- Valid hello aktualizuje hostname, agent_version, capabilities, hash, config_revision, last_seen, status `online`.
- Disconnect ustawia `reconnecting`, nie `offline` natychmiast.
- `AgentSessionRegistry` nadal trzyma wyłącznie aktywne sockety, a source-of-truth statusu jest storage.

- [x] **Step 1: test RED** — valid auth PASS; brak auth, zły credential i credential host-A z hello host-B => `1008`; DB status/runtimes aktualne.
- [x] **Step 2: uruchom** target tests.
- [x] **Step 3: implementacja GREEN** z `hmac.compare_digest` dla hashy.
- [x] **Step 4: test target + full suite**.
- [x] **Step 5: commit** `feat: authenticate persistent agent sessions`.

## Task 5: Heartbeat, grace period i publiczny host registry API

**Files:**
- Create: `hub/sentinel_bs_hub/registry.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Test: `tests/test_host_registry.py`

**Interfaces:**
- `HostRegistry(storage, reconnect_grace_seconds=10)`.
- `mark_online(...)`, `heartbeat(host_id)`, `mark_reconnecting(host_id)`, `expire_reconnecting(now)`.
- Heartbeat message payload walidowany `HeartbeatPayload(status="ok")` i aktualizuje `last_seen_at`.
- `GET /api/hosts` zwraca listę bez credential_hash; pola: host_id, hostname, label, agent_version, status, last_seen_at, capabilities, capabilities_hash, config_revision.
- `reconnecting` przechodzi do `offline` dopiero po grace period.

- [x] **Step 1: test RED** — disconnect => reconnecting; przed grace nadal reconnecting; po grace offline; heartbeat odświeża last_seen; API nie zawiera credential/hash.
- [x] **Step 2: uruchom** target tests.
- [x] **Step 3: implementacja GREEN**; cleanup może być wywoływany przy read/list i okresowo w lifespan tasku.
- [x] **Step 4: target + full suite**.
- [x] **Step 5: commit** `feat: track host heartbeat and connection states`.

## Task 6: Konfiguracja agenta i dynamic capabilities

**Files:**
- Modify: `pyproject.toml` — runtime `PyYAML>=6,<7`.
- Create: `agent/sentinel_bs_agent/config.py`
- Modify: `agent/sentinel_bs_agent/client.py`
- Modify: `shared/sentinel_bs_shared/protocol.py`
- Test: `tests/test_agent_config.py`
- Test: `tests/test_capabilities_update.py`

**Interfaces:**
- M1 config YAML minimum:
  ```yaml
  agent:
    label: os1
  features:
    ping: true
  ```
- `AgentConfigSnapshot(label, capabilities, capabilities_hash, revision)`.
- `ConfigManager(path)` ładuje poprawny config; revision zaczyna od 1 i rośnie tylko po zaakceptowanej zmianie semantycznej.
- Invalid reload zwraca błąd i zachowuje ostatni poprawny snapshot.
- `CapabilitiesUpdatePayload(capabilities, capabilities_hash, config_revision, label)`.
- Agent wysyła `capabilities_update` po zmianie; Hub aktualizuje registry bez restartu.

- [x] **Step 1: test RED** — valid load, semantic reload revision +1, invalid YAML zachowuje stary snapshot, WS capabilities_update aktualizuje hosta.
- [x] **Step 2: uruchom** target tests.
- [x] **Step 3: implementacja GREEN**; hash z kanonicznego JSON sort_keys.
- [x] **Step 4: target + full suite**.
- [x] **Step 5: commit** `feat: hot reload agent capabilities`.

## Task 7: Enrollment klienta i persistent reconnect loop

**Files:**
- Modify: `pyproject.toml` — runtime `httpx>=0.28,<1`.
- Modify: `agent/sentinel_bs_agent/client.py`
- Modify: `agent/sentinel_bs_agent/main.py`
- Create: `agent/sentinel_bs_agent/runtime.py`
- Test: `tests/test_agent_runtime.py`

**Interfaces:**
- `enroll_once(hub_http_url, token, hostname, agent_version) -> AgentIdentityFile` przez `httpx.AsyncClient`.
- `AgentRuntime`:
  - jeśli identity istnieje, nie używa enrollment tokenu;
  - jeśli brak identity, wymaga tokenu i enrolluje raz;
  - persistent WS z `Authorization` header;
  - hello po każdym connect;
  - heartbeat co konfigurowalny interwał;
  - reconnect exponential backoff: 1,2,4,8… max 30 s + jitter; testy wstrzykują sleeper/jitter, więc nie czekają realnie.
- Shutdown przez `asyncio.Event` bez traceback spam.

- [x] **Step 1: test RED** — identity reuse, enrollment once, reconnect po rozłączeniu, ponowne hello, heartbeat, bounded backoff.
- [x] **Step 2: uruchom** target tests.
- [x] **Step 3: implementacja GREEN** bez retry mutujących operacji (M1 nie ma takich operacji).
- [x] **Step 4: target + full suite**.
- [x] **Step 5: commit** `feat: add persistent agent reconnect runtime`.

## Task 8: Multi-agent integration i brak restartu Huba

**Files:**
- Create: `tests/test_m1_multi_agent_integration.py`
- Modify only for defects exposed by test: Hub/Agent M1 files.

**Interfaces / acceptance:**
- real Uvicorn na ephemeral port + SQLite temp DB;
- wygeneruj 2 enrollment tokens;
- enroll `os1` i `os2`;
- połącz oba agenty równocześnie;
- `GET /api/hosts` pokazuje 2 `online`;
- rozłącz/reconnect tylko `os1`, Hub nie restartuje się;
- `os2` pozostaje online;
- zmień config/capabilities `os1`, wyślij update; API pokazuje nową revision/capability w tej samej instancji Huba;
- po zakończeniu statusy przechodzą przez reconnecting/offline według kontrolowanego grace.

- [x] **Step 1: test RED** real-network scenariusza 2 agentów.
- [x] **Step 2: uruchom** target test i zidentyfikuj konkretny brak.
- [x] **Step 3: minimalny fix** tylko jeśli integration test ujawni defect.
- [x] **Step 4: `./RUN_TESTS.sh` + `git diff --check`**.
- [x] **Step 5: commit** `test: verify dynamic multi-agent host plane`.

## Task 9: CLI tokenu, dokumentacja i handoff M1

**Files:**
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`
- Test: `tests/test_hub_cli.py`

**Interfaces:**
- `sentinel-bs-hub serve` uruchamia serwer.
- `sentinel-bs-hub token create --db PATH --ttl 600` drukuje wyłącznie plaintext token jednorazowo; nie drukuje hash/DB secretów.
- README: dev setup, token creation, enrollment env vars, identity/config paths przewidziane dla późniejszego packagingu.
- HANDOFF: local branch/head, pełna weryfikacja, co dokładnie jest M1, co zostaje do M2, bootstrap SSH map i zasada push-per-milestone.

- [x] **Step 1: test RED** CLI token creation i brak tokenu w DB plaintext.
- [x] **Step 2: implementacja GREEN**.
- [x] **Step 3: aktualizacja README/HANDOFF** bez sekretów.
- [x] **Step 4: fresh verification Python 3.12: `./RUN_TESTS.sh`; `git diff --check`; `git status --short`; placeholder scan planu/kodu pod kątem niedokończonych markerów.**
- [x] **Step 5: commit** `docs: record Sentinel_BS M1 host plane`.

## Self-Review

- M1 spec coverage: enrollment, per-host identity, persistent outbound connection, heartbeat/reconnect, dynamic capabilities/config revision, SQLite WAL host registry, multi-agent/no-Hub-restart — pokryte.
- Security: plaintext token/credential tylko na granicy wydania; DB ma wyłącznie SHA-256 hash, porównanie przez `compare_digest`, brak sekretów w API/HANDOFF — pokryte.
- Out of scope M1: exec/files/service/git/jobs/audit/MCP/panel/systemd/deb — jawnie odroczone do kolejnych milestone'ów.
- Typy i nazwy używane między taskami są zdefiniowane wyżej.
- Brak niedokończonych placeholderów w instrukcjach implementacyjnych.
