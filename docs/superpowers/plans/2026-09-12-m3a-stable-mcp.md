# Sentinel_BS M3A Stable MCP Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [x]`) syntax for tracking.

**Goal:** Wystawić stały, host-agnostyczny kontrakt MCP nad istniejącymi Host Registry, JobBroker i Audit bez zmiany schematu narzędzi przy dodawaniu/restarcie hostów.

**Architecture:** Logika narzędzi będzie oddzielona od SDK jako `MCPToolService`, żeby testować domenę bez transportu. Warstwa `FastMCP` jedynie rejestruje stałe tool names i deleguje do serwisu. Streamable HTTP zostanie zamontowane w istniejącym Hubie na dokładnym `/mcp`, a top-level lifespan Huba jawnie uruchomi session manager MCP. M3A nie wystawia endpointu publicznie i nie traktuje braku auth jako gotowości produkcyjnej.

**Tech Stack:** Python 3.12+, FastAPI/Starlette ASGI, `mcp>=1.12.4,<2`, FastMCP v1 API, Streamable HTTP, SQLite WAL, pytest/pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- Python `>=3.12,<4`.
- SDK MCP jest pinowane do `>=1.12.4,<2`; v2 zmienia publiczne API i nie może wejść przypadkową aktualizacją.
- Toolset jest stały: `hosts_list`, `host_capabilities`, `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`, `job_get`, `audit_recent`.
- Tool names nigdy nie zawierają hostname ani host_id.
- Wszystkie mutujące operacje idą przez istniejący `JobBroker`; MCP nie omija policy agenta.
- `host_exec` przyjmuje `argv: list[str]`, nie shell string.
- Narzędzia submitujące job zwracają od razu rekord/job_id; wynik pobiera `job_get`.
- Serializacja MCP nie może ujawniać credential/hash ani surowego secret-bearing payloadu.
- Dynamic host add/reconnect/capability update nie zmienia listy MCP tools i nie wymaga restartu Huba.
- M3A nie dodaje publicznego auth, reverse proxy, DNS ani deployu produkcyjnego. Publiczny endpoint nie może zostać wystawiony przed osobnym auth/deploy gate.
- TDD: RED → GREEN → full regression → local commit.
- Push GitHub dopiero po pełnym zielonym M3A; handoff aktualizowany przy checkpointach.

---

## Task 1: SDK pin + niezależny MCPToolService

**Files:**
- Modify: `pyproject.toml`
- Create: `hub/sentinel_bs_hub/mcp_tools.py`
- Test: `tests/test_mcp_tools.py`

**Interfaces:**
- `MCPToolService(storage, registry, jobs, actor="mcp:internal")`.
- `hosts_list() -> list[dict[str, object]]`.
- `host_capabilities(host_id) -> dict[str, object]` zwraca publiczne metadata hosta i capability.
- async submit methods: `host_exec`, `host_script_run`, `host_read`, `host_edit`, `host_service`, `host_git`.
- `job_get(job_id) -> dict` z `found: false` dla nieznanego id.
- `audit_recent(host_id=None, operation=None, limit=50) -> list[dict]`.
- Job serializers zwracają `args_summary`, status/output/result metadata, nigdy credential hash ani raw dispatch args.

- [x] **Step 1 RED:** test exact mapping input→JobBroker, host lookup, unknown host/job, bezpieczna serializacja.
- [x] **Step 2:** target test ma failować z brakiem modułu/dependency.
- [x] **Step 3 GREEN:** implementacja facade bez zależności od `mcp` SDK wewnątrz modułu.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: add stable MCP tool service`.

## Task 2: FastMCP stable registration

**Files:**
- Create: `hub/sentinel_bs_hub/mcp_server.py`
- Test: `tests/test_mcp_server.py`

**Interfaces:**
- `build_mcp_server(service: MCPToolService) -> FastMCP`.
- SDK import v1: `from mcp.server.fastmcp import FastMCP`.
- Server stateless HTTP + JSON response.
- Dokładnie 10 tool names z Global Constraints.
- Tool signatures są host-agnostyczne i jawnie typowane; `host_edit` operation jest `write|append|replace`, Git operation pozostaje bezpiecznym subsetem M2.

- [x] **Step 1 RED:** introspekcja/list-tools sprawdza dokładny zbiór 10 nazw i brak hostname-specific tools.
- [x] **Step 2:** run target test.
- [x] **Step 3 GREEN:** rejestracja dekoratorami `@mcp.tool()` delegująca 1:1 do facade.
- [x] **Step 4:** target + full suite + diff check.
- [x] **Step 5:** commit `feat: register stable FastMCP tool contract`.

## Task 3: Streamable HTTP `/mcp` w istniejącym Hubie

**Files:**
- Modify: `hub/sentinel_bs_hub/app.py`
- Test: `tests/test_mcp_transport.py`

**Interfaces:**
- `create_app()` buduje `MCPToolService`, `FastMCP` i Streamable HTTP app.
- Top-level ASGI lifespan jawnie wykonuje `async with mcp.session_manager.run()`; mounted sub-app lifespan nie jest używany.
- Dokładny klient URL: `/mcp`.
- Istniejące `/healthz`, `/api/hosts`, `/api/enroll`, `/agent/ws` nadal działają.
- MCP pozostaje wewnętrzny/niepubliczny na M3A.

- [x] **Step 1 RED:** realny Uvicorn + oficjalny `streamable_http_client(".../mcp")` initialize/list_tools.
- [x] **Step 2:** ustal konkretny mount/path behavior SDK 1.12.4; test nie może polegać na redirect z `/mcp/mcp`.
- [x] **Step 3 GREEN:** minimalne lifespan+mount.
- [x] **Step 4:** target + pełny M0/M1/M2 regression + diff check.
- [x] **Step 5:** commit `feat: mount Streamable HTTP MCP endpoint`.

## Task 4: Realny MCP → JobBroker → Agent end-to-end

**Files:**
- Create: `tests/test_m3a_mcp_integration.py`

**Acceptance:**
- Real Uvicorn Hub + real AgentRuntime + temp SQLite + official MCP ClientSession.
- MCP initialize/list_tools zwraca dokładne 10 narzędzi.
- `hosts_list` widzi enrolled/online host.
- `host_exec` submituje job i zwraca job_id.
- `job_get` polling dochodzi do `success` i zwraca output.
- `audit_recent` widzi zdarzenie bez sekretów.
- Zmiana config/capabilities hosta nie zmienia tool list.
- Restart agenta nie wymaga restartu Huba/MCP i tool list pozostaje identyczna.

- [x] **Step 1 RED:** real-network MCP client test.
- [x] **Step 2:** inspect concrete failure, bez rozluźniania assertions.
- [x] **Step 3 GREEN:** tylko minimalne poprawki ujawnione integration testem.
- [x] **Step 4:** full suite + compileall + diff check.
- [x] **Step 5:** commit `test: verify stable MCP control plane`.

## Task 5: Dokumentacja, handoff i publikacja M3A

**Files:**
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkbox state.

**Interfaces:**
- README dokumentuje `/mcp`, stały toolset i wyraźnie zaznacza „internal/not yet publicly exposed/authenticated”.
- HANDOFF zapisuje exact SDK pin, test evidence, milestone SHA po publikacji i kolejny etap M3B packaging/deploy/auth gate.

- [x] **Step 1:** aktualizacja docs bez sekretów i bez twierdzenia, że publiczny endpoint już działa.
- [x] **Step 2:** fresh Python 3.12 + 3.13 suite.
- [x] **Step 3:** compileall, diff-check, unfinished-marker scan, clean worktree.
- [x] **Step 4:** commit `docs: record Sentinel_BS M3A stable MCP`.
- [ ] **Step 5:** milestone squash na aktualnym `origin/main`, ponowny fresh gate na publish tree, push feature + fast-forward main.

## Self-Review

- Spec core v1 toolset: komplet 10 nazw — pokryte.
- Dynamic host/capabilities bez tool-schema churn — pokryte integration testem.
- Streamable HTTP i oficjalny SDK — pokryte.
- Publiczne auth/reverse proxy/deploy nie są fałszywie uznane za część M3A; zostają bramką M3B.
- MCP nie omija JobBroker ani policy agenta.
