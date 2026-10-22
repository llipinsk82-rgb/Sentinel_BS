# Sentinel_BS — actual write barrier after ACL repair (2026-10-22)

Scope: ChatGPT's dedicated access tool; Franek AI is independent.

## Verified through native ChatGPT Sentinel_BS MCP

- Franek VM102 repository `/opt/blackserv-ai-repos/blackserv-ai`: `host_git status`, `diff`, `rev-parse HEAD` **PASS**; HEAD `bc381a61ae8245daa939276a6075ee2d411361f4`, clean worktree.
- Panel OS2 repository `/opt/bs-sandbox/panel`: the same three read-only Git operations **PASS**; HEAD `3def4fc19bbd4be512245de23a38093f18408101`, clean worktree.
- As the `sentinel-bs-agent` account, both repo roots and `.git/index` report `os.access(..., W_OK)=False` and `os.statvfs(...).f_flag & ST_RDONLY=True`. ACL inspection confirms `user:sentinel-bs-agent:rwx` (effective rwx) for repo root and `.git`, and effective rw for index.
- Reading the **live** `/etc/systemd/system/sentinel-bs-agent.service` from both hosts confirmed `ProtectSystem=strict`, `ProtectHome=read-only`, no `ReadWritePaths`. **Root cause of remaining inability to write through Git/script_run is the systemd mount namespace, not missing POSIX ACL.**
- `host_edit` write to a scratch file in `/opt` previously passed on both, because file edits route via separate privileged helper, outside the Agent's read-only systemd mount namespace.

## Required minimum systemd change

On **VM102** as root:
```bash
install -d -m 0755 /etc/systemd/system/sentinel-bs-agent.service.d
printf '[Service]\nReadWritePaths=/opt/blackserv-ai-repos/blackserv-ai\n' > /etc/systemd/system/sentinel-bs-agent.service.d/20-project-rw.conf
systemctl daemon-reload
systemctl restart sentinel-bs-agent
```

On **OS2 / VM101** as root:
```bash
install -d -m 0755 /etc/systemd/system/sentinel-bs-agent.service.d
printf '[Service]\nReadWritePaths=/opt/bs-sandbox/panel\n' > /etc/systemd/system/sentinel-bs-agent.service.d/20-project-rw.conf
systemctl daemon-reload
systemctl restart sentinel-bs-agent
```

No global `ReadWritePaths=/opt`, generic sudo, chmod 777, changing ownership or reducing `ProtectSystem`. This scoped service change grants OS write mounts only to the two repositories; YAML still checks `file_ops.paths` for `host_edit` and `host_git`. Note `python3` and `script_run` are execution mechanisms, not sandboxed by `file_ops.paths`.

After restart, retest from **the ChatGPT MCP plugin** (not via a separate SSH shell, because shell does not share Agent's systemd mount namespace): `host_script_run` use `os.access(..., W_OK)` and `os.statvfs(...).f_flag & ST_RDONLY`; `host_git status/diff/rev-parse`; a disposable, reversible Git write test as appropriate. Record both before/after evidence and do not deploy until verified.

**Status:** Git read operations PASS, Git writes NOT yet confirmed. Read-only systemd namespace is remaining root cause; the remediation requires a scoped privileged service drop-in. No systemd override was applied in this investigation.
