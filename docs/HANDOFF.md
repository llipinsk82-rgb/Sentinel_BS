# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-12

## Stan bieżący

GitHub `main` zawiera stabilne M2 Operations Control Plane na `05b64ecc77f7080f3a83fd62246cfecef661ed4b`.

M3A Stable MCP jest zaimplementowane lokalnie na branchu/worktree:

- branch: `feature/m3a-mcp`
- worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m3a-mcp`
- baza: GitHub `main` `05b64ecc77f7080f3a83fd62246cfecef661ed4b`
- plan: `docs/superpowers/plans/2026-09-12-m3a-stable-mcp.md`
- ostatni funkcjonalny commit przed finalnymi docs: `0785bb6`
- finalny lokalny gate: Python 3.12.14 `77 passed`; Python 3.13.5 `77 passed`; compileall/diff/marker scan PASS

Publish-tree verification przeszło na Pythonie 3.12.14 i 3.13.5: `77 passed` na obu. Publikacyjny commit M3A: `316c6b0f315eaa4f83e9fe553b67640b69ebcb46`. Po finalnym handoff commit ten branch jest gotowy do fast-forward GitHub `main`.

## Source of truth

- repo: `llipinsk82-rgb/Sentinel_BS`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- M0 plan: `docs/superpowers/plans/2026-09-12-m0-bootstrap.md`
- M1 plan: `docs/superpowers/plans/2026-09-12-m1-dynamic-host-plane.md`
- M2 plan: `docs/superpowers/plans/2026-09-12-m2-operations.md`
- M3A plan: `docs/superpowers/plans/2026-09-12-m3a-stable-mcp.md`

## Workflow CTO

Domyślnie `/cto /loop /minimal /handoff`. Praca odbywa się w izolowanym worktree. Lokalne commity są częste, GitHub dostaje milestone squash dopiero po pełnym zielonym gate. `main` zawsze oznacza ostatni stabilny milestone. Stop tylko przy krytycznym ryzyku, braku autoryzacji lub decyzji biznesowej.

## M0–M2 skrót

M0: versioned Hub/Agent protocol i realny WebSocket handshake.

M1: SQLite WAL host registry, single-use enrollment, per-host credential, identity `0600`, heartbeat/reconnect/grace, dynamic capabilities/hot reload oraz multi-agent test bez restartu Huba.

M2: lokalna policy, `exec/script_run/read/edit/service/git`, timeout/output limits, persistent jobs, ACK/result lifecycle, concurrency, replay protection, append-only audit/redaction oraz restrykcyjny profil Proxmox. Final M2 gate: `69 passed` na Pythonie 3.12.14 i 3.13.5.

## M3A wykonane lokalnie

- oficjalny Python MCP SDK pin: `mcp>=1.12.4,<2`; środowisko testowe używa `1.30.0`,
- `MCPToolService` oddziela domenę od SDK,
- dokładnie 10 stałych, host-agnostycznych tools: `hosts_list`, `host_capabilities`, `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`, `job_get`, `audit_recent`,
- mutacje idą wyłącznie przez istniejący `JobBroker`; brak alternatywnego bypassu policy,
- `host_exec` przyjmuje argv, nie shell string,
- FastMCP działa w stateless/json-response mode,
- Streamable HTTP działa dokładnie na `/mcp` bez `/mcp/mcp` i bez 307 redirectu,
- top-level FastAPI lifespan jawnie uruchamia `mcp.session_manager.run()`,
- istniejące `/healthz`, `/api/hosts`, `/api/enroll`, `/agent/ws` zachowują priorytet przed końcowym MCP mountem,
- realny MCP ClientSession wykonuje `host_exec`, polluje `job_get` do success i czyta zredagowany audit,
- hot reload capabilities nie zmienia listy MCP tools,
- restart agenta nie restartuje Huba/MCP i ta sama sesja MCP dalej widzi identyczne 10 tools.

## Ważna bramka bezpieczeństwa

M3A **nie jest jeszcze publicznym produkcyjnym MCP**. `/mcp` nie jest wystawione na Internet i nie uznajemy braku auth za stan produkcyjny. Publiczny auth, reverse proxy/DNS, packaging/systemd i kontrolowany deploy należą do M3B.

## Bootstrap SSH floty

Dedykowany bootstrap key Sentinel_BS działa na kontach `debian` + passwordless sudo:

- VM100 `os1.blackserv.eu` — `192.168.0.100`,
- VM101 `os2.blackserv.eu` — `192.168.1.100`,
- VM102 `franek.blackserv.eu` — `192.168.2.100`.

Klucz Sentinel_BS został usunięty z kont root. Materiał prywatny nie jest w repo.

## GitHub access

Dedykowany write deploy key dla repo `llipinsk82-rgb/Sentinel_BS` jest skonfigurowany na matce przez alias SSH `github-sentinel-bs`. Pozwala na normalny `git fetch/push` bez PAT i bez przechowywania sekretów w repo.

## Następny etap — M3B

Kolejność CTO:

1. packaging/install layout Huba i agenta,
2. systemd units + dedicated users/permissions,
3. reproducible install/upgrade/rollback workflow,
4. dedykowany lekki LXC dla Huba na Proxmoxie,
5. kontrolowany deploy Huba i agentów do 3 VM + Proxmox,
6. osobny auth gate dla MCP,
7. dopiero po auth: reverse proxy + `mcp.blackserv.eu`,
8. test z prawdziwej sesji ChatGPT/Codex: restart/add host bez utraty stałego MCP toolsetu.

Nie wyłączamy istniejących Bridge/SentinelX podczas migracji.

## Narzędzia i continuity

- SentinelX na matce pozostaje bootstrap/admin plane podczas budowy,
- GitHub = source-of-truth,
- Superpowers = planning/TDD/debug/verification/worktrees,
- Context7 = aktualne API bibliotek,
- aktywne przypomnienie `Sentinel_BS Loop` wraca co godzinę do niezakończonej pracy,
- continuity checkpoint: `sentinelx_context_sxc_DH6PYTRD`.

Znane nieblokujące warningi: FastAPI/Starlette TestClient emituje 2 upstream deprecation warnings (`httpx`/AnyIO). Real Uvicorn/MCP/WebSocket integration działa poza tą deprecated ścieżką; warningów nie maskujemy.
