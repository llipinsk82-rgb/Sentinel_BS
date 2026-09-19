# Sentinel_BS break-glass

Use this only when the normal ChatGPT → Sentinel_BS MCP path is unavailable. It is local, root-only, has no network listener and cannot execute arbitrary shell commands.

Installed command: `sudo sentinel-bs-breakglass ...`

Allowed actions:

- `status --role hub|agent` — fixed `systemctl is-active` checks.
- `check --role hub|agent` — verifies the active release manifest.
- `restart --role hub|agent` — restarts only Sentinel_BS units for that role.
- `verify-release --release-id <40-char-sha>` — verifies one already-installed release.
- `reinstall-release --role hub|agent --release-id <40-char-sha>` — re-activates a verified installed release via the existing rollback primitive.

There is deliberately no command/shell/script option and no remote endpoint. Audit records are written as bounded JSONL to `/var/log/sentinel-bs/breakglass.jsonl` with action/result/role/release only.

If the normal command symlink is unavailable, execute the independent installed copy directly: `/usr/local/lib/sentinel-bs-breakglass/sentinel_bs_breakglass.py`.
