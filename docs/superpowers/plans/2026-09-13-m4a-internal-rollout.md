# M4A Internal Rollout Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:executing-plans task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Uruchomić prywatny Sentinel_BS Hub w dedykowanym LXC na Proxmoxie oraz cztery enrolled agenty (VM100, VM101, VM102, Proxmox) bez publicznego wystawiania MCP.

**Architecture:** Hub działa w unprivileged CT103 na `192.168.1.200:8780` i jest osiągalny wyłącznie przez prywatne sieci BlackServ. Agenty inicjują outbound HTTP enrollment + WebSocket do Huba. Publiczny reverse proxy i auth MCP pozostają poza M4A i są wymaganym gate M4B.

**Tech Stack:** Proxmox VE 9.2.4, Debian 12 LXC, Python 3.12 portable release bundle, systemd, SQLite WAL, FastAPI/FastMCP, prywatne bridge vmbr1/vmbr2/vmbr3.

**Spec:** `docs/superpowers/specs/2026-09-12-sentinel-bs-design.md`

## Global Constraints

- GitHub `main` jest ostatnim stabilnym milestone; żadnego force push.
- M4A nie konfiguruje publicznego DNS/reverse proxy ani nie wystawia `/mcp` do Internetu.
- CT103: unprivileged, 1 vCPU, 768 MB RAM, 512 MB swap, 8 GB disk, onboot=1.
- CT103 network: `vmbr2`, `192.168.1.200/24`, gateway `192.168.1.254`, search domain `blackserv.eu`.
- Hub binduje prywatnie do `0.0.0.0:8780`; LXC nie ma publicznego interfejsu.
- Agenty działają jako `sentinel-bs-agent`; root tylko przez privileged helper Unix socket.
- Enrollment values są single-use i podawane wyłącznie przez stdin; nie trafiają do Git, argv ani trwałego env.
- Istniejący SentinelX i Bridge pozostają aktywne przez cały rollout.
- Rollout zatrzymuje się przy utracie któregokolwiek istniejącego serwisu/VM, konflikcie IP, niezgodnym manifest SHA albo failed health gate.

---

### Task 1: Konfigurowalny prywatny bind Huba

**Files:**
- Modify: `deploy/systemd/sentinel-bs-hub.service`
- Modify: `tools/install.py`
- Test: `tests/test_installer_layout.py`

**Interfaces:**
- Installer dla roli `hub` tworzy `/etc/sentinel-bs/hub.env` mode `0640` z `SENTINEL_BS_HUB_HOST` i `SENTINEL_BS_HUB_PORT`.
- Hub unit nie hardcoduje `--host 127.0.0.1`; używa istniejących defaultów CLI/env.
- Default staging nadal pozostaje `127.0.0.1:8780`; rollout M4A jawnie ustawia `0.0.0.0:8780`.

- [x] Step 1 RED: test default hub.env oraz explicit private bind override.
- [x] Step 2 GREEN: minimalna implementacja installer/unit.
- [x] Step 3: target tests + full regression.
- [x] Step 4: commit `build: make hub bind deployment-configurable`.

### Task 2: Produkcyjne profile czterech hostów

**Files:**
- Create: `config/production/os1.yaml`
- Create: `config/production/os2.yaml`
- Create: `config/production/franek.yaml`
- Create: `config/production/proxmox.yaml`
- Test: `tests/test_production_profiles.py`

**Interfaces:**
- VM profiles: `exec/files/git/heartbeat`; bez root script runner.
- Read paths: `/etc`, `/var/log`; writable operational roots: `/opt`, `/srv`, `/var/www`, `/home/debian` tam gdzie istnieją.
- Proxmox: `pct/qm/pvesh/pvesm` privileged z kontrolowanymi subcommandami; `destroy` DENY.
- Smoke operation na każdym hoście: `hostname` oraz `uptime`; Proxmox dodatkowo `pvesh get /nodes`.

- [x] Step 1 RED: parse + expected capabilities + destructive Proxmox denial.
- [x] Step 2 GREEN: cztery profile bez sekretów.
- [x] Step 3: full regression + diff check.
- [x] Step 4: commit `config: add BlackServ production host profiles`.

### Task 3: Release candidate M4A

**Files:** no binary artifacts in Git.

**Interfaces:**
- Clean worktree required by `tools/build_release.py`.
- Portable runtime: `/opt/bs-sandbox/.uv-python/cpython-3.12.14-linux-x86_64-gnu`.
- Artifact lives under `/tmp/sentinel-bs-m4a-*` and manifest release id equals exact Git HEAD.

- [x] Step 1: full Python 3.12 regression + compile/diff gate.
- [x] Step 2: build tar.gz from clean committed HEAD.
- [x] Step 3: verify manifest and record SHA/path in operational checkpoint only, not Git secrets.

### Task 4: Create private Hub LXC CT103

**Infrastructure:**
- VMID: `103`
- hostname: `hub.blackserv.eu`
- template: `debian-12-standard_12.12-1_amd64.tar.zst`
- storage: `local`
- rootfs: 8G
- cores: 1
- memory: 768 MB
- swap: 512 MB
- unprivileged: yes
- net0: `name=eth0,bridge=vmbr2,ip=192.168.1.200/24,gw=192.168.1.254`
- nameserver: `1.1.1.1`
- searchdomain: `blackserv.eu`
- onboot: 1

- [x] Step 1: recheck VMID 103 and IP candidate immediately before create.
- [x] Step 2: download Debian template if missing.
- [x] Step 3: create and start CT103; no public interface.
- [x] Step 4: verify hostname/IP/gateway/DNS and memory footprint.
- [x] Step 5: confirm VM100/101/102 remain running with unchanged PIDs.

### Task 5: Deploy Hub internally

**Interfaces:**
- Push M4A tar.gz to CT103 and extract under `/root/sentinel-bs-release`.
- Run bundled installer as root with role `hub`, bind `0.0.0.0`, port `8780`.
- Enable/start `sentinel-bs-hub.service`.
- Health: `GET http://192.168.1.200:8780/healthz` from Proxmox and all 3 VMs.
- `/mcp` remains private; no reverse proxy/DNS change.

- [x] Step 1: install verified bundle offline.
- [x] Step 2: enable/start Hub and verify systemd/journal.
- [x] Step 3: four-source private health checks.
- [x] Step 4: backup initial Hub DB before first fleet enrollment.

### Task 6: Enroll and install four agents

**Live checkpoint 2026-09-13:** release/profile/helper layout jest gotowy na os1, os2, franek i Proxmox; dołączenie hostów i online gate pozostają do wykonania.

**Targets:**
- VM100 `os1.blackserv.eu` / `192.168.0.100` via `debian` + sudo.
- VM101 `os2.blackserv.eu` / `192.168.1.100` via `debian` + sudo.
- VM102 `franek.blackserv.eu` / `192.168.2.100` via `debian` + sudo.
- Proxmox `blackserv.eu` via local root install.

**Interfaces:**
- Hub creates separate single-use enrollment value per host.
- Installer gets enrollment via stdin only.
- Agent env stores only Hub WS URL; identity is `0600`.
- Enable/start `sentinel-bs-privileged.socket` + `sentinel-bs-agent.service`.

- [x] Step 1: deploy os1, health/online gate.
- [x] Step 2: deploy os2, health/online gate.
- [x] Step 3: deploy franek, health/online gate.
- [x] Step 4: deploy Proxmox agent, health/online gate.
- [x] Step 5: Hub registry shows exactly four intended production hosts online.

### Task 7: Internal end-to-end acceptance

**Interfaces:**
- Official MCP client connects to `http://192.168.1.200:8780/mcp`.
- `hosts_list` returns four hosts without schema change.
- `host_exec` safe smoke on each host -> `job_get` success.
- Proxmox privileged helper executes allowed `pvesh get /nodes`; destructive `pct/qm destroy` remains denied locally.
- Restart os1 agent only; Hub/MCP and other three hosts remain online; os1 reconnects without tool schema change.

- [ ] Step 1: run four-host MCP smoke.
- [ ] Step 2: run Proxmox privileged helper smoke + denial test.
- [ ] Step 3: restart one agent and verify reconnect continuity.
- [ ] Step 4: verify existing SentinelX/Bridge still healthy.

### Task 8: Handoff and M4A publication

**Files:**
- Modify: `README.md`
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkbox state.

- [ ] Step 1: record CT103/IP/release SHA/host IDs without credentials.
- [ ] Step 2: full code regression 3.12 + 3.13 and live fleet health evidence.
- [ ] Step 3: publish milestone branch + fast-forward `main` without force.
- [ ] Step 4: continuity checkpoint.
- [ ] Step 5: hand off to M4B auth/public; explicitly state `/mcp` is still private and unauthenticated externally.

## Self-Review

- Spec stable Hub endpoint: covered by CT103 + private Hub deployment.
- Dynamic host registration/reconnect: covered by four-host rollout and os1 restart test.
- Privilege separation: preserved; no broad sudo agent.
- No public unauthenticated MCP: hard gate; M4A makes no public proxy/DNS changes.
- Rollback: versioned M3B installer retained; existing SentinelX/Bridge remain fallback/bootstrap plane.
- No VM reboot required for M4A; Proxmox rename already completed and separately verified.
