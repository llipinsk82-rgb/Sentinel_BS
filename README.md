# Sentinel_BS

Wewnętrzny BlackServ control plane: jeden stabilny Hub MCP oraz lekkie agenty łączące się outbound. Architektura source-of-truth: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## Stan: M3B Packaging & Privilege Separation

M0–M2 zbudowały protokół, dynamiczny host plane, policy, jobs i audit. M3A dodało stały, host-agnostyczny MCP. M3B przygotowuje system do bezpiecznej instalacji na Debianie 12/Proxmoxie bez wymagania systemowego Pythona 3.12.

M3B dostarcza:

- portable CPython 3.12.14 w release bundle,
- offline wheelhouse wszystkich zależności,
- SHA-256 manifest całego release i tamper detection,
- twardy gate `clean Git worktree + release_id == HEAD`,
- versioned releases `/opt/sentinel-bs/releases/<git-sha>`,
- atomowy `/opt/sentinel-bs/current`,
- rollback wyłącznie do istniejącego i zweryfikowanego release,
- systemd dla Huba, agenta i privileged helpera,
- agent działający jako dedykowany `sentinel-bs-agent` z `NoNewPrivileges=yes`,
- root helper dostępny tylko przez lokalny Unix socket `0660 root:sentinel-bs-agent`,
- brak broad sudo i brak root `script_run`,
- jawne `privileged: true` tylko dla strukturalnych command/service rules,
- jednorazowy enrollment przez stdin; wartość enrollment nie trafia do persistent env,
- identity `0600`, config root-owned `0640`,
- ochrona immutable release przed przypadkowym zapisem `.pyc`.

> **Nie wykonano jeszcze rollout na VM ani Proxmoxie.** M3B kończy się zweryfikowanym artefaktem i installerem. Produkcyjny Hub LXC, agenty floty, publiczny auth i reverse proxy są osobnym gate M4.

## Stały MCP

Streamable HTTP działa wewnętrznie dokładnie pod `/mcp`. SDK jest pinowane do `mcp>=1.12.4,<2` (zweryfikowane z `mcp 1.30.0`). Toolset jest stały niezależnie od liczby hostów:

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

Mutacje idą zawsze: MCP → `MCPToolService` → `JobBroker` → authenticated Agent → lokalna policy.

## Development

Wymagany Python `>=3.12,<4`.

```bash
python3.12 -m venv .venv
.venv/bin/pip install -e '.[dev]'
./RUN_TESTS.sh
```

## Release bundle

Builder wymaga czystego Git worktree i pełnego SHA bieżącego `HEAD`:

```bash
.venv/bin/python -m tools.build_release \
  --repo-root "$PWD" \
  --runtime /path/to/cpython-3.12-runtime \
  --output-dir /tmp/sentinel-bs-release \
  --release-id "$(git rev-parse HEAD)"
```

Bundle `linux-x86_64` zawiera:

```text
runtime/              portable Python 3.12
wheelhouse/           offline wheels
install.py            standalone installer/rollback
sentinel_bs_release.py
systemd/
manifest.json
```

Manifest śledzi hash, mode i bezpieczne symlinki. Absolutny/escape symlink, zmiana pliku albo nieujęty plik powoduje FAIL.

## Instalacja Huba

Installer sam nie publikuje Huba do Internetu i nie startuje usług automatycznie w stagingu.

```bash
runtime/bin/python3.12 -B install.py install \
  --source . \
  --role hub
```

Hub unit binduje `127.0.0.1:8780`. Publiczny reverse proxy/auth dochodzi dopiero w M4.

## Instalacja agenta

Pierwsza instalacja wymaga configu, URL Huba i jednorazowej wartości enrollment podanej przez stdin:

```bash
printf '%s\n' "$ONE_SHOT" | runtime/bin/python3.12 -B install.py install \
  --source . \
  --role agent \
  --config /path/to/config.yaml \
  --hub-http-url https://hub.example.internal \
  --hub-ws-url wss://hub.example.internal/agent/ws \
  --enrollment-stdin
```

Po enrollment persistent `agent.env` zawiera tylko URL WebSocket. Identity ma mode `0600`; jednorazowa wartość nie jest zapisywana do env ani configu.

## Privilege separation

Agent nie jest rootem. Zwykłe operacje wykonuje pod `sentinel-bs-agent`. Tylko reguły jawnie oznaczone `privileged: true` są delegowane do root helpera, który ponownie ładuje root-owned `/etc/sentinel-bs/config.yaml` i jeszcze raz egzekwuje policy.

Przykład Proxmox:

```yaml
allowed_commands:
  - command: pct
    allowed_subcommands: [list, status, start, reboot]
    privileged: true
```

Domyślny profil nie dopuszcza `pct destroy`, `qm destroy`, wipe storage ani kasowania backupów.

## Rollback

```bash
runtime/bin/python3.12 -B install.py rollback \
  --role agent \
  --release-id <40-hex-git-sha>
```

Rollback odmawia przełączenia na brakujący albo zmodyfikowany release. `current` jest zmieniany atomowo.

## Evidence M3B

Realny smoke na matce, bez zmian usług produkcyjnych:

- portable Python 3.12.14 relocation + venv: PASS,
- clean-source release gate: PASS,
- tar.gz około 50 MB; rozpakowany bundle około 125 MB,
- manifest verify: PASS,
- offline venv install z bundled runtime/wheelhouse: PASS,
- `sentinel-bs-hub --help`: PASS,
- `sentinel-bs-agent --help`: PASS,
- `sentinel-bs-privileged --help`: PASS,
- realny staging Hub + realny staging Agent enrollment/connect: PASS,
- identity `0600`: PASS,
- tamper detection po zmianie wheel: PASS,
- systemd parser gate: PASS.

Binary release artifacts pozostają poza Git i mogą być zawsze odbudowane z `main`.

## Testy

```bash
./RUN_TESTS.sh
.venv/bin/python -m compileall -q agent hub shared tools
git diff --check
```

Kluczowe integracje:

- `tests/test_m1_multi_agent_integration.py` — reconnect/hot reload,
- `tests/test_m2_operations_integration.py` — policy/jobs/replay/audit,
- `tests/test_m3a_mcp_integration.py` — MCP → Hub → Agent oraz restart bez schema churn,
- `tests/test_privileged_helper.py` — Unix-socket helper i defense-in-depth,
- `tests/test_installer_layout.py` — release/current/rollback/systemd/enrollment layout,
- `tests/test_release_bundle.py` — manifest/tamper/safe archive,
- `tests/test_build_release_source.py` — clean Git source gate.

`.dev/`, identity, enrollment values, lokalne DB, release binaria i klucze prywatne nie trafiają do Git.
