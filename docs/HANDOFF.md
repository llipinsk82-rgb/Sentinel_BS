# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-12

## Stan

M0 i M1 są historycznymi baseline. M2 Operations Control Plane jest zakończony, zweryfikowany i przygotowany do publikacji na GitHub `main`.

Source of truth:

- repo: `llipinsk82-rgb/Sentinel_BS`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- M0 plan: `docs/superpowers/plans/2026-09-12-m0-bootstrap.md`
- M1 plan: `docs/superpowers/plans/2026-09-12-m1-dynamic-host-plane.md`
- aktywny lokalny branch: `feature/m1-host-plane`
- publikacyjny commit M1: `3c4b021f923d78d99a7a2e443cb853cc0edd7c9f`
- finalny `main` po publikacji zawiera M1 + ten handoff.

## Workflow CTO

Pracujemy lokalnie w izolowanym worktree. Lokalne commity są częste i małe; GitHub aktualizujemy po ważnym, kompletnie zielonym milestone. `HANDOFF.md` jest aktualizowany przy istotnych checkpointach i przed zmianą sesji. `main` na GitHub ma reprezentować ostatni stabilny milestone.

Domyślny tryb: `/cto /loop /minimal /handoff`, z krytycznym review `/roast`.

## M1 wykonane

- SQLite WAL host registry,
- `HostStatus`: online/reconnecting/offline/disabled/revoked,
- single-use enrollment token z TTL,
- trwały UUID `host_id`,
- indywidualny credential per host; DB przechowuje tylko SHA-256 hash,
- HTTP `POST /api/enroll`, generic 401 dla invalid/used/expired tokenu,
- atomowa identity agenta `0600`, bez credentialu w `repr`,
- WebSocket `/agent/ws` z `Authorization: Bearer`,
- cross-host credential rejection,
- hello aktualizuje hostname/version/capabilities/revision/last_seen,
- heartbeat aktualizuje `last_seen`,
- disconnect => `reconnecting`, po grace => `offline`,
- startup Huba resetuje transient online/reconnecting do offline do czasu reconnectu,
- `GET /api/hosts` wystawia tylko publiczne runtime metadata,
- dynamic `capabilities_update` bez restartu Huba,
- lokalny YAML config z semantycznym hash/revision,
- invalid reload zachowuje ostatni poprawny snapshot,
- AgentRuntime: identity reuse, enrollment tylko przy braku identity, persistent WS, heartbeat, reconnect exponential backoff + jitter,
- realny hot reload configu podczas aktywnego połączenia,
- CLI: `sentinel-bs-hub token create` oraz `sentinel-bs-hub serve`,
- realny integration test 2 agentów: enrollment, równoległe online, capability change, restart jednego agenta, drugi pozostaje online, Hub nie restartuje się.

## Bezpieczeństwo M1

- plaintext enrollment token jest emitowany tylko przy utworzeniu i nie trafia do DB,
- plaintext host credential wraca tylko podczas enrollment i lokalnie trafia do identity `0600`,
- credential hash nie jest zwracany przez `/api/hosts`,
- `.dev/`, `.venv*`, cache i egg-info są ignorowane przez Git,
- bootstrap SSH key ani private key path/material nie są commitowane.

## Bootstrap SSH floty

Ujednolicony dostęp bootstrapowy:

- VM100 `os1.blackserv.eu` — `192.168.0.100` — użytkownik `debian` + passwordless sudo,
- VM101 `os2.blackserv.eu` — `192.168.1.100` — użytkownik `debian` + passwordless sudo,
- VM102 `franek.blackserv.eu` — `192.168.2.100` — użytkownik `debian` + passwordless sudo.

Dedykowany klucz Sentinel_BS jest na kontach `debian`; wpisy Sentinel_BS z kont root zostały usunięte. Sekretów nie przechowujemy w repo.

## Serwer-matka / narzędzia

SentinelX działa na `blackserv.eu` i służy jako bootstrap/administracja podczas budowy. Udowodniono wcześniej, że restart jego agenta reconnectuje w tej samej sesji ChatGPT bez utraty toola — to zachowanie jest wymaganiem docelowego Sentinel_BS.

Dostępne workflow: SentinelX + GitHub + Superpowers + Context7. Bridge'y pozostają równolegle i nie są wyłączane podczas M1/M2.

## Znane nieblokujące rzeczy

FastAPI/Starlette TestClient emituje dwa upstream deprecation warnings związane z `httpx`/AnyIO. Realny Uvicorn/WebSocket runtime nie korzysta z tej deprecated ścieżki; warningów nie maskujemy.

## Weryfikacja końcowa M1

- Python 3.12.14: `34 passed`,
- Python 3.13.5: `34 passed`,
- `compileall`: PASS na obu runtime,
- `git diff --check`: clean,
- brak niedokończonych markerów w kodzie,
- realny test dwóch agentów/reconnect/hot reload bez restartu Huba: PASS.


## M2 rozpoczęte lokalnie

- branch/worktree: `feature/m2-operations` / `.worktrees/m2-operations`,
- baza: GitHub `main` `8e3d338961a1f304f2e5fad8c0728f7449495182`,
- baseline: Python 3.12.14 `34 passed`,
- plan: `docs/superpowers/plans/2026-09-12-m2-operations.md`,
- push dopiero po pełnym zielonym M2.
- publikacyjny commit M2: `76f6888a421ab38c087200d05303bd7fdb88ee22`
- lokalna szczegółowa historia M2 pozostaje w worktree `feature/m2-operations`; GitHub dostaje milestone squash.


### Checkpoint M2-A — local operations foundation

- `23cb7b8` local policy model + path/command/service guardrails,
- `3b6bd62` bounded executor: exec/script/read/edit/service/git,
- `2e24c5b` persistent job state + job protocol,
- `db6c586` append-only audit + redaction,
- pełny regression: `59 passed` na Python 3.12.14,
- branch nadal lokalny; brak pushu przed końcem M2.

## Następny milestone — M2 Operations

M2 ma dodać lokalną politykę wykonania i operacje infrastrukturalne: `exec`, `script_run`, `read`, `edit`, `service`, `git`, następnie model jobs, timeout/output limits, idempotency tam gdzie potrzebna oraz append-only audit/redaction. Proxmox dostaje osobny restrykcyjny profil. Destrukcyjne operacje nie będą zwykłą capability.


## M2 wykonane lokalnie

- policy model: command/file/service rules + hard limits,
- `exec` bez shella, `script_run`, scoped `read/edit`, structured `service`, safe Git subset,
- timeout + kill process-group + bounded output,
- persistent job states/protocol,
- AgentJobRunner: concurrency semaphore + bounded replay cache,
- heartbeat/config maintenance działa równolegle z jobami,
- Hub JobBroker: dispatch/ACK/result lifecycle,
- append-only audit + args summary + secret/private-key redaction,
- realny M2 integration: Uvicorn + AgentRuntime + SQLite + exec/read/edit/git + denial + replay exactly-once,
- przykładowe profile `config/examples/vps.yaml` i restrykcyjny `config/examples/proxmox.yaml`,
- Proxmox default policy jawnie nie dopuszcza `pct destroy` ani `qm destroy`.

Lokalne kluczowe commity M2: `23cb7b8`, `3b6bd62`, `2e24c5b`, `db6c586`, `2a19e88`, `2fde6ad`, `a34a95c`.


## Weryfikacja końcowa M2

- Python 3.12.14: `69 passed`,
- Python 3.13.5: `69 passed`,
- `compileall`: PASS na obu runtime,
- `git diff --check`: clean,
- brak niedokończonych markerów w kodzie/config/tests,
- realny M2 integration Uvicorn ↔ AgentRuntime ↔ JobBroker: PASS,
- replay `job_id` nie powtarza side-effectu,
- Proxmox example profile: `pct/qm destroy` DENY.

## Następny milestone — M3 Stable MCP + Packaging

M3 ma wystawić stały host-agnostyczny MCP toolset nad istniejącym JobBrokerem, dodać `job_get`/audit read, przygotować systemd/deb/install workflow dla Huba i agentów oraz dopiero potem wykonać kontrolowany deploy do dedykowanego LXC i floty. Schemat MCP nie może zależeć od liczby hostów. Panel WWW/Cloudflare pozostaje kolejnym etapem po działającym MCP.

## Automatyzacja /loop

Aktywne przypomnienie `Sentinel_BS Loop` wraca co godzinę do niezakończonej pracy i kontynuuje z aktualnego handoff/checkpointu. Zatrzymuje się tylko przy krytycznym ryzyku, braku wymaganej autoryzacji albo decyzji biznesowej użytkownika.
