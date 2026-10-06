# Sentinel_BS — handoff po Hub canary d0080e6

## Status authoritative

Implementation/release source:
`d0080e6ca7b0ed632dadf30e1de114dfc8a833e5`

Branch:
`feature/m5b-policy-manager`

Live Hub CT103:
`d0080e6ca7b0ed632dadf30e1de114dfc8a833e5`

Live Agents:
`31c4b1a36ea38cce2b20f452efa432b52083d41f` on os1, os2, Franek and Proxmox.

The Hub canary is complete and technically GREEN. Agent rollout is intentionally blocked by the owner-browser visual gate.

## Final source gates

- Python 3.12: 1115/1115 PASS.
- Python 3.13: 1115/1115 PASS.
- pip check: PASS on both.
- Final fixes after 5ee1e9e:
  - 7538730 restores update_available wiring to HostRowView.
  - d0080e6 completes Premium UI baseline: global cross-engine scrollbar baseline, forced-colors fallback, and real textarea.resize-none CSS override.
- Manual changed-UI static review: no native alert/confirm/prompt, no inline click handlers, per-route titles present, form novalidate/textarea contract checked.
- The exact frontend-design-premium audit_project.py and DESIGN.md npx lint were unavailable on the execution host; do not claim those automated gates ran.
- Final whole-branch review was self-review because no fresh review subagent was available; no remaining Critical/Important issue found.

## Canonical release

Artifact:
`/opt/bs-sandbox/sentinel-bs-d0080e6ca7b0-linux-x86_64.tar.gz`

SHA-256:
`f56448a6dd061ce8974e94ad2b86017858b65ada3ce7f6da2119fbf1219ccae8`

Size:
`49,526,510` bytes

Mode/owner:
`0600 root:root`, single link

Manifest SHA-256:
`be26be86a6a660cc76822381ae5b5081da0f5c7069dd58d97dd3ee5d67a9975b`

Deterministic A/B build: byte-identical PASS.

Fresh package verification:
- exact release id d0080e6...
- 4,775 manifest files
- 1,048 symlinks
- 4,777 tar members
- bundled bytecode 0
- strict manifest PASS
- disposable offline Hub install PASS
- installed manifest PASS allowing venv
- packaged Hub/Agent/privileged CLI smoke PASS
- non-venv bytecode 0

## CT103 canary

Pre-canary backup:
`/var/backups/sentinel-bs-pre-d0080e6-final`

Backup contains:
- full `/etc/sentinel-bs`
- current release and service snapshot
- SQLite online backup `hub.db` with integrity `ok`
- pre-canary hashes

Staged archive on CT103:
`/var/tmp/sentinel-bs-d0080e6ca7b0-linux-x86_64.tar.gz`

Before install the staged archive passed lifecycle hardened validation and extraction plus strict manifest verification.

Official install path used:
`install.py upgrade --source <verified extracted release> --role hub`

Post-canary verification:
- current symlink exact d0080e6...
- break-glass strict verify PASS
- sentinel-bs-hub active
- NRestarts=0
- /healthz HTTP 200
- SQLite integrity ok
- fleet 4/4 online
- Agents remain 31c4...
- no nonfinal jobs
- no active Policy applies
- all protected /etc/sentinel-bs files hash-identical to pre-canary snapshot
- MCP public auth remains cloudflare-access
- Panel auth remains cloudflare-access
- Policy Manager remains enabled
- journal shows clean stop/start and all four Agent WebSocket reconnects
- unauthenticated local /panel/ remains 403 (fail-closed)

## HARD GATE

Do NOT roll Agents on plain /go.

Required next evidence: fresh logged-in owner-browser visual acceptance of the live d0080e6 panel. Check at minimum:
- Hosts
- Activity
- View Config
- Edit Config

Accept only explicit owner confirmation such as `visual PASS` / `wygląd OK`, ideally with fresh screenshots.

## After visual PASS

Roll Agents one at a time in this order:
`os1 -> os2 -> Franek -> Proxmox`

Use only official `install.py upgrade --role agent` path and after each host verify:
- exact release id
- agent + privileged helper service state
- reconnect/heartbeat
- fleet remains healthy
- no nonfinal jobs
- no active Policy applies
- preserved config/identity/env

Require Hub + 4 Agents = 5/5 exact d0080e6 before any live Policy config migration.

Production source profiles changed, but live Agent configs are still untouched.

## Workspace warning

The feature worktree still contains pre-existing dirty `docs/HANDOFF.md` and many untracked backup files. Never blind clean/reset and never include them in a commit without explicit review.

Continuity context:
`sentinelx_context_sxc_MGATE00S`, revision 46.
