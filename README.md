# Sentinel_BS

Wewnętrzny BlackServ control plane: jeden stabilny Hub i lekkie agenty łączące się outbound. Architektura source-of-truth: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## Stan: M2 Operations Control Plane

M0 zbudowało minimalny Hub/Agent, M1 dodało dynamiczny host plane, enrollment, identity, reconnect i hot reload. M2 dodaje bezpieczny rdzeń operacyjny:

- lokalnie egzekwowaną politykę agenta,
- `exec` bez `shell=True` — wyłącznie argv,
- `script_run` tylko przez jawnie dozwolony interpreter,
- scoped `read` i `edit` z ochroną przed `..`/symlink escape,
- strukturalne `service` actions,
- zamknięty subset Git: `status`, `diff`, `log`, `rev-parse`, `add`, `commit`,
- timeout, kill process-group i bounded output,
- trwałe jobs w SQLite WAL,
- replay cache po `job_id`, więc duplicate dispatch nie wykonuje side-effectu drugi raz,
- append-only audit i redakcję sekretów,
- osobne profile przykładowe VPS i Proxmox.

Publiczny MCP i panel WWW nadal nie są częścią M2. Mutujące joby nie mają publicznego HTTP endpointu; Hub udostępnia `JobBroker` jako wewnętrzny rdzeń pod późniejszy MCP/panel.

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

Health i registry:

```bash
curl -fsS http://127.0.0.1:8780/healthz
curl -fsS http://127.0.0.1:8780/api/hosts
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

Po pierwszym enrollment agent korzysta z zapisanej identity `0600`; token nie jest już potrzebny.

## Polityka lokalna

Przykładowy profil VPS: `config/examples/vps.yaml`.

```yaml
allowed_commands:
  - journalctl

file_ops:
  paths:
    - path: /opt/blackserv-app
      access: rw

services:
  app:
    unit: blackserv-app.service
    actions: [status, restart, is-active]

features:
  exec: true
  files: true
  services: true
  git: true
```

Zmiana semantyczna configu zwiększa `config_revision`, atomowo podmienia policy dla nowych jobów i wysyła `capabilities_update`. Błędny YAML nie zastępuje ostatniego poprawnego snapshotu.

### Profil Proxmox

`config/examples/proxmox.yaml` jest celowo ostrzejszy. `pct`, `qm`, `pvesh`, `pvesm` są regułami strukturalnymi z listą dozwolonych subcommandów. Domyślny profil pozwala m.in. na inventory/status/start/reboot/get, ale nie pozwala na `pct destroy`, `qm destroy`, wipe storage ani kasowanie backupów.

## Jobs i audit

Hub jest właścicielem rekordu joba:

`queued → dispatched → running → success | failed | timed_out | cancelled`

Agent utrzymuje bounded cache ostatnich wyników. Replay tego samego `job_id` zwraca wynik z cache zamiast wykonywać operację ponownie.

Audit przechowuje actor, host, operation, bezpieczne `args_summary`, job/correlation id, result i duration. Pełny script/edit content, credentials, private keys i typowe token/password values nie są zapisywane do auditu.

## Testy

```bash
./RUN_TESTS.sh
python -m compileall -q agent hub shared
git diff --check
```

Kluczowe testy integracyjne:

- `tests/test_m1_multi_agent_integration.py` — dynamiczne hosty/reconnect/hot reload bez restartu Huba,
- `tests/test_m2_operations_integration.py` — realny Uvicorn + AgentRuntime + broker + exec/read/edit/git + policy denial + replay + audit.

`.dev/`, identity, tokeny, credentials, lokalne DB i klucze prywatne nie trafiają do Git.
