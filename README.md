# Sentinel_BS

Wewnętrzny BlackServ control plane: jeden stabilny Hub oraz lekkie agenty łączące się outbound. Dokument źródłowy architektury: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## Stan: M1 Dynamic Host Plane

M1 dostarcza:

- SQLite WAL jako trwały registry hostów,
- jednorazowe tokeny enrollment z TTL,
- trwały `host_id` UUID i indywidualny credential per host,
- wyłącznie hashe tokenów/credentiali w bazie Huba,
- identity agenta zapisywaną atomowo z mode `0600`,
- uwierzytelniony outbound WebSocket Agent → Hub,
- heartbeat oraz statusy `online`, `reconnecting`, `offline`, `disabled`, `revoked`,
- grace period po rozłączeniu,
- reconnect z exponential backoff + jitter,
- lokalny YAML config z rewizją semantyczną,
- hot reload capabilities bez restartu Huba,
- `GET /api/hosts` bez danych credentialowych,
- realny test dwóch agentów, restartu jednego hosta i zmiany capabilities przy nieprzerwanym działaniu Huba.

M1 nadal nie zawiera operacji `exec/read/edit/service/git`, systemu jobs/audit, publicznego MCP, panelu WWW ani produkcyjnego pakowania/systemd. To kolejne milestone'y.

## Development

Wymagany Python `>=3.12,<4`.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./RUN_TESTS.sh
```

### Uruchomienie lokalnego Huba

```bash
mkdir -p .dev
.venv/bin/sentinel-bs-hub serve \
  --db .dev/hub.db \
  --host 127.0.0.1 \
  --port 8780
```

Health:

```bash
curl -fsS http://127.0.0.1:8780/healthz
```

Registry hostów:

```bash
curl -fsS http://127.0.0.1:8780/api/hosts
```

### Enrollment lokalnego agenta

W drugim terminalu utwórz token jednorazowy:

```bash
TOKEN="$(.venv/bin/sentinel-bs-hub token create --db .dev/hub.db --ttl 600)"
```

Utwórz przykładowy config:

```bash
cat > .dev/os1.yaml <<'YAML'
agent:
  label: os1
features:
  ping: true
YAML
```

Pierwszy start agenta wykonuje enrollment i zapisuje identity:

```bash
SENTINEL_BS_IDENTITY_PATH=.dev/os1-identity.json \
SENTINEL_BS_CONFIG_PATH=.dev/os1.yaml \
SENTINEL_BS_HUB_HTTP_URL=http://127.0.0.1:8780 \
SENTINEL_BS_HUB_WS_URL=ws://127.0.0.1:8780/agent/ws \
SENTINEL_BS_ENROLLMENT_TOKEN="$TOKEN" \
.venv/bin/sentinel-bs-agent
```

Przy kolejnych uruchomieniach token enrollment nie jest potrzebny, ponieważ agent korzysta z zapisanej identity.

`.dev/` jest ignorowane przez Git. Nie commitujemy identity, tokenów, credentiali ani lokalnych baz danych.

## Hot reload configu

Agent obserwuje config podczas aktywnej sesji. Zmiana semantyczna, np.:

```yaml
agent:
  label: os1-new
features:
  heartbeat: true
  ping: true
```

zwiększa `config_revision` i wysyła `capabilities_update` do działającego Huba. Błędny YAML nie zastępuje ostatniego poprawnego snapshotu.

## Testy

```bash
./RUN_TESTS.sh
git diff --check
```

Kluczowy test M1 znajduje się w `tests/test_m1_multi_agent_integration.py` i uruchamia realny Uvicorn, realne HTTP enrollment oraz dwa równoległe WebSocket agenty.
