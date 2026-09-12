# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-12

## Stan

M0 Bootstrap jest zaimplementowany i zweryfikowany na gałęzi `feature/m0-bootstrap`.

Source of truth:

- repo: `llipinsk82-rgb/Sentinel_BS`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- M0 plan: `docs/superpowers/plans/2026-09-12-m0-bootstrap.md`
- M0 implementation code head przed aktualizacją tego handoffu: `d7be0dfb9db8e74ac52438e6a7a9ec7cf839e2de`

## M0 wykonane

- monorepo Python dla `hub/`, `agent/`, `shared/`,
- wymaganie runtime `Python >=3.12,<4`,
- shared protocol v1 z typami hello/heartbeat/capabilities/jobs/error/ping/pong,
- walidowany `Envelope` z UUID message id i UTC timestamp,
- Hub FastAPI `GET /healthz`,
- Hub WebSocket `/agent/ws`,
- in-memory M0 registry sesji agentów,
- walidacja hello + ping/pong + close `1008` dla invalid protocol,
- outbound Agent client (`websockets.asyncio.client.connect`),
- CLI Hub i Agent,
- realny integration test Uvicorn ↔ WebSocket Agent,
- samodzielny `RUN_TESTS.sh`,
- `.gitignore` dla lokalnych artefaktów.

## Weryfikacja

- Python 3.13.5 na matce: `12 passed`,
- izolowany Python 3.12.14: `12 passed`,
- `git diff --check`: clean,
- real-network Hub ↔ Agent hello/pong: PASS.

Znany nieblokujący warning: aktualne FastAPI/Starlette TestClient emituje dwa upstream deprecation warnings dotyczące `httpx`/AnyIO. Nie wyciszono ich sztucznie; nie dotyczą ścieżki runtime Hub ↔ Agent.

## Bootstrap SSH floty

Dedykowany klucz bootstrap Sentinel_BS jest aktywny na koncie `debian`; private key i jego materiał NIE są w repo.

- VM100: `os1.blackserv.eu` — `192.168.0.100` — `debian` + passwordless sudo,
- VM101: `os2.blackserv.eu` — `192.168.1.100` — `debian` + passwordless sudo,
- VM102: `franek.blackserv.eu` — `192.168.2.100` — `debian` + passwordless sudo.

Klucz Sentinel_BS został usunięty z kont root na tych VM; model bootstrapu jest ujednolicony na `debian + sudo`.

## Serwer-matka

SentinelX działa na `blackserv.eu` i ma świadomie rozszerzony profil administracyjny na czas budowy Sentinel_BS. Zweryfikowano wcześniej, że restart agenta SentinelX reconnectuje w tej samej sesji ChatGPT bez utraty narzędzia — to jest wymagane zachowanie docelowego Sentinel_BS.

## Co NIE jest jeszcze M0

Brak produkcyjnego deployu Huba/agenta. Nie ma jeszcze enrollment, trwałych credentials, reconnect/backoff, heartbeat/grace status, dynamic capabilities/hot reload, persistent registry/SQLite, jobs, lokalnej polityki, audit, MCP endpointu, panelu ani pakietów systemd/deb.

## Następny krok — M1 Dynamic Host Plane

Kolejność CTO:

1. osobny plan M1,
2. single-use enrollment + per-host identity,
3. persistent Agent WebSocket z reconnect/backoff,
4. registry + heartbeat + `online/reconnecting/offline/disabled/revoked`,
5. dynamic capabilities + config revision,
6. SQLite WAL storage abstraction,
7. test 2+ agentów oraz add/restart bez restartu Huba,
8. commit/push + aktualizacja handoff.

Bridge'y pozostają bez zmian; nie wyłączamy ich w M1.

## Automatyzacja /loop

Aktywne przypomnienie `Sentinel_BS Loop` wraca co godzinę do niezakończonej pracy. Domyślny tryb projektu: `/cto /loop /minimal /handoff` z krytyczną oceną `/roast`.
