## M4A Internal Rollout — stan bieżący

- Proxmox node rename domknięty: node `blackserv`, FQDN `blackserv.eu`; stare `new` usunięte po health gate PASS.
- Rollback backup rename: `/var/backups/pve-rename-20260913T094629Z`.
- VM100/101/102 przeszły rename bez restartu guestów; PID-y zachowane.
- M4A worktree: `feature/m4a-internal-rollout`.
- plan: `docs/superpowers/plans/2026-09-13-m4a-internal-rollout.md`.
- baseline M4A po Task 2: `111 passed` na Pythonie 3.12.14.
- release candidate: `d13d42fb3f47703409d30007024ca265bdf210b5`, tar.gz ~50 MB, manifest PASS.
- CT103 `hub.blackserv.eu` utworzony jako unprivileged Debian 12 LXC: `192.168.1.200/24`, vmbr2, 1 vCPU, 768 MB RAM, 512 MB swap, 8 GB disk.
- `sentinel-bs-hub.service` na CT103 jest active; prywatny bind `0.0.0.0:8780`; health PASS z matki i VM100/101/102.
- Hub DB checkpoint sprzed enrollmentów: `/var/lib/sentinel-bs/hub.db.pre-enrollment`.
- QEMU Guest Agent działa na VM100/101/102 i jest preferowaną drogą rolloutową z matki.
- os1 ma już staged: `/tmp/sentinel-bs-m4a.tar.gz`, `/tmp/sentinel-bs-profile.yaml`, `/tmp/sentinel-bs-enroll`; agent nie jest jeszcze potwierdzony jako zainstalowany/online.
- os2/franek/proxmox agent rollout jeszcze nie wykonany.
- publiczny `mcp.blackserv.eu` i auth należą do M4B i nie są jeszcze wystawione.

# Sentinel_BS — HANDOFF

Aktualizacja: 2026-09-12

## Stan bieżący

GitHub `main` zawiera opublikowane M3B Packaging & Privilege Separation: `403e9341ef9428abb20b7260462666e726e216e3`.

M3B jest zakończone i opublikowane; następny etap to M4 Controlled Rollout + Auth:

- branch: `feature/m3b-packaging`
- worktree: `/opt/bs-sandbox/Sentinel_BS-local/.worktrees/m3b-packaging`
- baza historyczna M3B: GitHub `main` `073bd286bc5622d06da18ec1158bed5f6d25b698`
- plan: `docs/superpowers/plans/2026-09-12-m3b-packaging.md`
- publikacyjny milestone code commit: `e11b82457ba306ccfa70dfc526ea238e30de5461`
- finalny GitHub `main` po handoff: `403e9341ef9428abb20b7260462666e726e216e3`
- finalny lokalny gate: Python 3.12.14 `106 passed`; Python 3.13.5 `106 passed`; compileall/diff/marker scan PASS

Publish-tree gate: Python 3.12.14 `106 passed`; Python 3.13.5 `106 passed`; compileall/diff/marker scan PASS.

## Source of truth

- repo: `llipinsk82-rgb/Sentinel_BS`
- design: `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`
- plany M0/M1/M2/M3A/M3B: `docs/superpowers/plans/`
- GitHub deploy przez alias SSH `github-sentinel-bs`
- continuity: `sentinelx_context_sxc_DH6PYTRD`

## Workflow CTO

Domyślnie `/cto /loop /minimal /handoff`. Praca w izolowanym worktree, małe lokalne commity, GitHub dopiero po pełnym zielonym milestone. `main` = ostatni stabilny milestone. Stop tylko przy krytycznym ryzyku, braku autoryzacji lub decyzji biznesowej.

## M0–M3A w skrócie

- M0: versioned Hub/Agent protocol + realny WebSocket handshake.
- M1: SQLite registry, enrollment, per-host identity, heartbeat/reconnect/grace, hot reload capabilities.
- M2: lokalna policy, exec/script/read/edit/service/git, persistent jobs, replay protection, audit/redaction, restrykcyjny Proxmox profile.
- M3A: dokładnie 10 stałych host-agnostycznych MCP tools, Streamable HTTP `/mcp`, realny MCP → Hub → Agent → job/audit oraz restart agenta bez utraty toolsetu.

## M3B wykonane

### Privilege separation

- agent pozostaje non-root (`sentinel-bs-agent`) i ma `NoNewPrivileges=yes`,
- root dostępny wyłącznie przez `sentinel-bs-privileged`,
- helper ma tylko lokalny Unix socket `/run/sentinel-bs/privileged.sock`, mode `0660`, group `sentinel-bs-agent`,
- helper ponownie ładuje root-owned config dla każdego requestu,
- tylko command/service rules z `privileged: true` mogą wejść w root context,
- root `script_run`, root files i root Git są DENY,
- Proxmox `pct/qm/pvesh/pvesm` są privileged i mają jawne subcommand allowlists,
- `pct destroy` i `qm destroy` nadal DENY.

### Enrollment i systemd

- `sentinel-bs-agent enroll` jest oddzielone od normalnego `run`,
- produkcyjny service nie przechowuje enrollment value,
- installer przyjmuje pierwszy enrollment wyłącznie przez stdin,
- identity `0600`, config `0640 root:sentinel-bs-agent`,
- `/etc/sentinel-bs` pozostaje root-owned bez prawa zapisu dla agenta,
- units: Hub, Agent, privileged `.socket` + `.service`,
- `PYTHONDONTWRITEBYTECODE=1` chroni bundled runtime przed modyfikacją `.pyc` przez root helper/installer.

### Portable release

- portable CPython 3.12.14, linux x86_64,
- runtime relokowalny; os1/franek nie muszą mieć systemowego Pythona 3.12,
- offline wheelhouse,
- manifest SHA-256 + modes + safe symlinks,
- absolute/escape symlinks DENY,
- tamper/unlisted file DENY,
- builder odmawia dirty Git tree albo `release_id != HEAD`,
- installer buduje venv dopiero pod finalnym `/opt/sentinel-bs/releases/<SHA>`, żeby shebangi nie wskazywały staging path,
- `current` przełączany atomowo dopiero po verify/install/layout success,
- rollback tylko do istniejącego release z poprawnym manifestem.

## M3B real smoke evidence

Wszystko wykonane wyłącznie w `/tmp`/staging na matce; żadnego rollout na VM ani produkcyjnych unitach:

- portable Python relocation/venv: PASS,
- final clean bundle tar.gz: ~50 MB, unpacked ~125 MB,
- manifest verify z tar.gz: PASS,
- offline install Huba z bundled Python/wheelhouse: PASS,
- CLI Hub/Agent/Privileged: PASS,
- installed release verify po venv: PASS,
- real staging Hub start: PASS,
- real jednorazowy enrollment staging Agenta: PASS,
- real Agent outbound connect i status `online`: PASS,
- identity mode `0600`: PASS,
- persistent env bez enrollment markerów: PASS,
- celowa modyfikacja wheel → tamper detected: PASS,
- systemd parser gate przeciw systemd matki: PASS.

Błędy złapane i naprawione podczas smoke przed rolloutem:

1. import bundled verifier tworzył nieujęty `__pycache__`,
2. rootowe tworzenie venv modyfikowało `.pyc` bundled runtime,
3. venv budowany w `.staging-*` miał martwe absolutne shebangi po rename.

## Bootstrap SSH floty

Dedykowany bootstrap key na `debian` + passwordless sudo:

- VM100 `os1.blackserv.eu` — `192.168.0.100`,
- VM101 `os2.blackserv.eu` — `192.168.1.100`,
- VM102 `franek.blackserv.eu` — `192.168.2.100`.

Inventory: wszystkie Debian 12/x86_64/systemd 252; os1 i franek mają systemowy Python 3.11, os2 dodatkowo 3.12. Portable bundle rozwiązuje tę różnicę.

## Nadal NIE wykonano

- nie utworzono dedykowanego Hub LXC,
- nie zainstalowano Sentinel_BS na VM100/101/102 ani Proxmoxie,
- nie zmieniono reverse proxy,
- nie wystawiono publicznie `/mcp`,
- nie wdrożono publicznego auth/OAuth/Cloudflare Access,
- istniejące Bridge i SentinelX pozostają bez zmian.

## Następny etap — M4 Controlled Rollout + Auth

Kolejność CTO:

1. zaplanować i utworzyć lekki Hub LXC na Proxmoxie z backup/rollback,
2. zbudować release z opublikowanego M3B `main`,
3. wdrożyć Hub prywatnie i wykonać health/MCP smoke po LAN,
4. enrollment + agent rollout po jednym hoście: os1 → os2 → franek → Proxmox,
5. na każdym hoście sprawdzić policy/capabilities/helper/reconnect,
6. dodać właściwy auth dla publicznego MCP,
7. dopiero wtedy reverse proxy/DNS `mcp.blackserv.eu`,
8. test z prawdziwego ChatGPT/Codex: restart/add host bez utraty stałego toolsetu,
9. istniejące Bridge wyłączać dopiero po równoważności i okresie obserwacji.

## Narzędzia / continuity

SentinelX na matce pozostaje bootstrap/admin plane. GitHub jest source-of-truth. Superpowers prowadzi planning/TDD/debug/verification. Context7 służy do aktualnej dokumentacji. Automatyzacja `Sentinel_BS Loop` wraca co godzinę do aktualnego HANDOFF.

Znane nieblokujące warningi: FastAPI/Starlette TestClient emituje 2 upstream deprecation warnings (`httpx`/AnyIO); realne Uvicorn/MCP/WebSocket integration działa poza tą deprecated ścieżką.
