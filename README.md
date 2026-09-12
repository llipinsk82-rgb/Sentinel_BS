# Sentinel_BS

Wewnętrzny BlackServ control plane: jeden stabilny Hub i lekkie agenty łączące się outbound. Architektura source-of-truth: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## Stan: M3A Stable MCP

M0 zbudowało minimalny Hub/Agent, M1 dodało trwały dynamiczny host plane, a M2 bezpieczny operations/job/audit plane. M3A dodaje nad tym **stały, host-agnostyczny kontrakt MCP** bez zmiany tool schema przy dodawaniu, restarcie lub zmianie capabilities hostów.

MCP używa oficjalnego Python SDK z pinem `mcp>=1.12.4,<2`; aktualnie zweryfikowana wersja środowiska to `1.30.0`. Streamable HTTP działa dokładnie pod `/mcp`.

> M3A jest nadal etapem wewnętrznym. `/mcp` nie jest jeszcze publicznie wystawione ani uznane za produkcyjnie uwierzytelnione. Publiczny auth, packaging/systemd i kontrolowany deploy są osobnym gate M3B.

## Stały toolset MCP

Lista narzędzi pozostaje identyczna niezależnie od liczby hostów:

- `hosts_list`
- `host_capabilities`
- `host_exec`
- `host_script_run`
- `host_read`
- `host_edit`
- `host_service`
- `host_git`
- `job_get`
- `audit_recent`

Operacje wykonawcze nie omijają warstw bezpieczeństwa: MCP → `MCPToolService` → `JobBroker` → uwierzytelniony Agent → lokalna policy. `host_exec` przyjmuje `argv: list[str]`, a nie shell string.

Joby są asynchroniczne: tool submitujący operację zwraca `job_id`, a status/wynik pobiera się przez `job_get`. Audit zwraca wyłącznie zredagowane metadata/summary.

## Development

Wymagany Python `>=3.12,<4`.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./RUN_TESTS.sh
```

### Lokalny Hub

```bash
mkdir -p .dev
.venv/bin/sentinel-bs-hub serve \
  --db .dev/hub.db \
  --host 127.0.0.1 \
  --port 8780
```

Endpointy lokalne:

```text
GET  http://127.0.0.1:8780/healthz
GET  http://127.0.0.1:8780/api/hosts
POST http://127.0.0.1:8780/api/enroll
WS   ws://127.0.0.1:8780/agent/ws
MCP  http://127.0.0.1:8780/mcp
```

### Enrollment agenta

```bash
TOKEN="$(.venv/bin/sentinel-bs-hub token create --db .dev/hub.db --ttl 600)"
cp config/examples/vps.yaml .dev/agent.yaml

SENTINEL_BS_IDENTITY_PATH=.dev/identity.json \
SENTINEL_BS_CONFIG_PATH=.dev/agent.yaml \
SENTINEL_BS_HUB_HTTP_URL=http://127.0.0.1:8780 \
SENTINEL_BS_HUB_WS_URL=ws://127.0.0.1:8780/agent/ws \
SENTINEL_BS_ENROLLMENT_TOKEN="$TOKEN" \
.venv/bin/sentinel-bs-agent
```

Po pierwszym enrollment agent korzysta z zapisanej identity `0600`; token jednorazowy nie jest później potrzebny.

## Polityka lokalna i M2 operations

Przykładowy profil VPS znajduje się w `config/examples/vps.yaml`. Agent lokalnie egzekwuje command/file/service rules i limity. `exec` działa bez `shell=True`, `script_run` wymaga jawnie dozwolonego interpretera, file operations są path-scoped, a Git jest zamkniętym subsetem operacji.

`config/examples/proxmox.yaml` jest celowo ostrzejszy. `pct`, `qm`, `pvesh` i `pvesm` mają jawne dozwolone subcommandy; domyślny profil nie dopuszcza `pct destroy`, `qm destroy`, wipe storage ani kasowania backupów.

Hub jest właścicielem rekordu joba:

`queued → dispatched → running → success | failed | timed_out | cancelled`

Agent utrzymuje bounded replay cache po `job_id`, więc duplicate dispatch nie wykonuje side-effectu drugi raz. Audit przechowuje actor, host, operation, bezpieczne `args_summary`, job/correlation id, result i duration — bez pełnych secret-bearing payloadów.

## Dynamiczne hosty bez MCP schema churn

Agent wysyła `capabilities_update` po poprawnej zmianie configu. Błędny YAML pozostawia ostatnią poprawną policy. Restart agenta daje stan `reconnecting` z grace period i reconnect bez restartu Huba.

M3A ma realny test, który utrzymuje tę samą sesję MCP podczas:

1. wykonania realnego joba na AgentRuntime,
2. hot reload capabilities,
3. restartu agenta,
4. ponownego pojawienia się hosta online.

Lista 10 MCP tools pozostaje niezmieniona przez cały scenariusz.

## Testy

```bash
./RUN_TESTS.sh
.venv/bin/python -m compileall -q agent hub shared
git diff --check
```

Kluczowe testy integracyjne:

- `tests/test_m1_multi_agent_integration.py` — dynamiczne hosty/reconnect/hot reload,
- `tests/test_m2_operations_integration.py` — policy/jobs/replay/audit,
- `tests/test_mcp_transport.py` — oficjalny MCP client → dokładne `/mcp`,
- `tests/test_m3a_mcp_integration.py` — realny MCP → Hub → Agent → job/result/audit + reload/restart bez restartu Huba.

`.dev/`, identity, tokeny, credentials, lokalne DB i klucze prywatne nie trafiają do Git.
