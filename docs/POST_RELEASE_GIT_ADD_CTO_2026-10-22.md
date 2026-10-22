# Sentinel_BS / ChatGPT MCP Git-write repair — 2026-10-22

## Outcome
PASS on VM102 Franek and VM101 OS2 Panel. Sentinel_BS is the administration tool for ChatGPT, not the internal autonomy engine for Franek.

## Three independent causes
1. Execute-only ACL on project parent directories (/opt/blackserv-ai-repos, /opt/bs-sandbox) initially prevented agent traversal. Owner applied targeted parent traverse ACL, repo rwx and default ACL.
2. Agent service ProtectSystem=strict initially made the repo filesystem read-only for the Agent despite Linux ACLs. Owner added narrowly scoped ReadWritePaths for VM102 /opt/blackserv-ai-repos/blackserv-ai and OS2 /opt/bs-sandbox/panel.
3. Actual MCP host_git add still failed policy_denied: unsafe write path because OperationExecutor._open_parent_no_symlinks used O_RDONLY|O_DIRECTORY, requiring read permission in execute-only ancestor directories. Live proof on BOTH hosts: opening those parents for read failed EACCES(13) while O_PATH|O_DIRECTORY|O_NOFOLLOW succeeded.

## Source fix and tests
Source change agent/sentinel_bs_agent/executor.py uses O_PATH|O_DIRECTORY|O_NOFOLLOW for safe dirfd traversal (O_RDONLY fallback). O_NOFOLLOW plus O_DIRECTORY still disallow symlink components; operations on final files still undergo OS permission checking. New tests/test_execute_only_parent_dirfd.py covers execute-only ancestors and symlink denial.
Git commits: source 73cb3d566b8229d11b2c724653e3107f194e9116, tests/fix 0f11d8371a5210df5ff9f48c402230d1140a8ed1 on feature/m5b-policy-manager.
Targeted pytest: 98 PASS, 1 deselected (system root path test). Full suite as unprivileged user on live Proxmox: 1095 PASS, 32 FAIL, 1 skipped. The FAIL cases predominantly required access to protected host /etc paths; we DID NOT rerun them as root on a live host. Therefore do not claim full suite 100% pass.

## Exact offline release and safe rollout
New release 0f11d8371a5210df5ff9f48c402230d1140a8ed1. Archive SHA256 eb4a4f7e3643ad73e4d2b63accd6ba1a597595736c45b1ac73e4cc913020b544; SHA independently verified at each target before installer.
Canary OS2 and then Franek VM102 upgraded via the official install.py upgrade --role agent using verified extracted archive. Both running new release and Agent/helper socket active. Previous release 4e415cd407de95e8a4d5c328f301109db5030957 remains for rollback. Backup at /root/sentinel-bs-dirfd-predeploy-20261022/ on EACH host contains previous release pointer and /etc/sentinel-bs directory. Installed config.yaml and identity.json remained byte-for-byte equal to backups.
Hub CT103 remains ef053dd, OS1 and Proxmox Agent remain 4e415cd, as these do not require the targeted project-parent fix.

## E2E tests from real native ChatGPT Sentinel_BS plugin
- Both hosts reconnected and observed ONLINE (fleet 4/4).
- Both project repo roots and .git/index writable in Agent systemd namespace (not read-only).
- On EACH real source repo: disposable file created by host_script_run; MCP host_git add completed success code 0; git reset and file unlink completed success; git status --short empty after cleanup. This tests the exact MCP tool, not only raw shell Git. No test commits, pushes or source-code modifications.
- host_service is-active on both Agents: active, exit 0. 10 MCP tools remained registered in ChatGPT.

## Remaining boundaries
The whole Sentinel_BS is not declared fully production-accepted: privileged /etc edits after changing YAML, real Git push, controlled service action and complete 32 environment-dependent tests still need separate validation. Previous tiny preprod files under /opt remain documented in PREPROD_E2E_CHATGPT_MCP_2026-10-22.md.
