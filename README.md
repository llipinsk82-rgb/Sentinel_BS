# Sentinel_BS

Wewnętrzny BlackServ control plane: jeden stabilny Hub MCP oraz lekkie agenty łączące się outbound. Architektura source-of-truth: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`.

## Stan: M4A Internal Rollout

M0–M3B zbudowały protokół, dynamiczny host plane, policy/jobs/audit, stały MCP oraz bezpieczny packaging. M4A uruchomiło ten stos na produkcyjnej prywatnej infrastrukturze BlackServ.

Stan live po M4A:

- Hub: CT103 `hub.blackserv.eu`, `192.168.1.200:8780`, unprivileged Debian 12 LXC,
- cztery enrolled agenty: `os1`, `os2`, `franek`, `proxmox`, wszystkie `online`,
- jeden finalny release całej floty: `6926930081a2e57bef049aad4746801ee6500529`,
- dokładnie 10 stałych host-agnostycznych MCP tools,
- realny MCP → Hub → Agent → job/result/audit PASS na czterech hostach,
- Proxmox privileged helper: `pvesh get /nodes` PASS, destructive subcommand DENY potwierdzony,
- restart/reconnect agenta nie zmienia `host_id` ani MCP tool schema,
- fallback plane SentinelX + Franek Bridge pozostał zdrowy,
- finalny gate kodu: `117 passed` na Pythonie 3.12.14 i `117 passed` na Pythonie 3.13.5.

M4A nadal jest **wyłącznie prywatne**. `/mcp` nie jest wystawione publicznie. M4B dodaje auth, reverse proxy i `mcp.blackserv.eu`, a dopiero potem test z ChatGPT/Codex.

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

Domyślny installer Huba binduje `127.0.0.1:8780`. Deployment może jawnie ustawić prywatny bind oraz restrykcyjną MCP Host/Origin allowlistę; live M4A używa `192.168.1.200:8780`. Publiczny reverse proxy/auth należy do M4B.

## Instalacja agenta

Pierwsza instalacja może wykonać enrollment od razu przez stdin albo użyć `--defer-enrollment`, aby najpierw bezpiecznie rozłożyć layout/systemd bez sekretu. Wariant jednofazowy:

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

Jeżeli `allowed_commands` jawnie zawiera `cp` lub `sudo cp`, `host_exec` sprawdza
każdy absolutny operand źródłowy przez `file_ops.paths` jako odczyt, a katalog/docelowy
operand jako zapis; niedozwolone opcje i ścieżki względne są odrzucane. To jest
ograniczony adapter dla `cp`, nie ogólna izolacja systemu plików dla innych poleceń
`host_exec`. Sprawdzenie rozwiązuje istniejące symlinki przed uruchomieniem, ale nie
jest kontenerową ochroną przed równoległą podmianą ścieżki po autoryzacji.

## Rollback

```bash
runtime/bin/python3.12 -B install.py rollback \
  --role agent \
  --release-id <40-hex-git-sha>
```

Verify the archive against the expected SHA-256 from the trusted release source before extracting it. The release manifest verifies packaged file hashes, sizes and modes, tracked directory modes, and packaged symlink targets. The installed verifier checks the same packaged files and permits the locally generated `venv` as an extra directory. The installer builds it offline from the bundled Python runtime and wheelhouse. Generated files have no manifest hashes or mode records. Generated symlinks must resolve to existing paths inside the same release, including absolute interpreter links created by CPython. Reinstall from a verified archive when recreating an installation at a different path.

Upgrade checks the selected release without changing its runtime cache. It verifies the source and staged candidate, builds and checks the candidate's `venv`, and validates applicable Agent configuration before updating the installed configuration, systemd units or `current`. Run the installer with `-B` to suppress Python bytecode writes.

Hub rollback can remove untracked, installer-owned, single-link `.pyc` files in runtime `__pycache__` directories and remove the resulting empty untracked cache directories. The installer first verifies the inactive target with allowances for those exact paths, then verifies it again after cleanup. Tracked content remains subject to manifest verification at each step. Loose untracked bytecode and unsafe cache entries fail verification. Rollback switches `current` atomically after verification succeeds.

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

### Windows: command resolution

Windows allowed_commands rules authorize one pinned native executable.
For example powershell.exe, PowerShell and its authorized full path
refer to the same binary. An explicit C:\Program Files\Git\cmd\git.exe
rule also accepts git and git.exe when unambiguous. Bare system names
resolve from system directories first; other bare names require a unique
candidate in the administrator-controlled Program Files PATH. Prefer
absolute paths for third-party tools. Relative, UNC, device and reparse
paths are refused. Existing explicit .com rules remain exact; aliases do
not add support for scripts or other executable extensions.

Both exec and script_run use the same approved absolute binary, preserve
argument-vector restrictions and refuse ambiguous aliases. Before launch,
Windows checks executable and ancestor ownership and write permissions,
and holds verified handles to prevent replacement. Install tools in a
protected directory (for example Program Files); a writable developer
checkout or removable drive is not a trusted executable location. Do not
grant broader permissions to work around a denial. This is executable
path protection, not a sandbox for arbitrary authorized programs.
Linux agent policy is unchanged; no new YAML fields are required.

### Windows runtime configuration status

The host panel reports Windows YAML support from the live negotiated session: unavailable, read-only, or write supported. This is not a grant of permission to save: the existing owner checks, CSRF protection, digest conflict checks and agent-side YAML validation still apply. The Linux root-attested policy compatibility flag remains separate and is not changed by the Windows runtime editor.
