# Sentinel_BS — ChatGPT MCP end-to-end preproduction audit
Date: 2026-10-22 (UTC). Scope: ChatGPT plugin `Sentinel_BS` -> OpenAI secure tunnel -> Hub CT103 -> four production-connected Agents. Test **only**: controlled scratch files, read-only repository inspection and denied policy paths; no application deployment, code changes, service restart or Git push.

## CTO verdict — CONDITIONAL NO-GO for full remote administration

**Transport and controlled file management: PASS.** ChatGPT can invoke all 10 exposed MCP tool entrypoints, discover all four hosts and perform `host_edit` write + readback on each. This verifies the *actual ChatGPT plugin* path, not just a private local SDK connection.

**Direct developer workflows: FAIL.** `host_git status` cannot enter actual Franek or Panel BlackServ repository directories because `sentinel-bs-agent` lacks Linux traverse permissions. YAML `/opt: rw` alone does not grant POSIX filesystem access to Git, `host_exec` or `script_run`. Do not claim "production-ready for autonomous code edits" yet.

### Host and test matrix

| Host | Online | Scratch write under /opt | Readback | Project Git |
| --- | --- | --- | --- | --- |
| Franek VM102 | PASS | PASS | PASS | FAIL (OS EACCES) |
| Proxmox | PASS | PASS | PASS | Not tested on a project |
| OS1 | PASS | PASS | PASS | Not tested on a project |
| OS2 | PASS | PASS | PASS | FAIL (OS EACCES) |

Host IDs: Franek `7d92df56-dcda-4fd6-ad16-4d9f38bc4e13`, Proxmox `8c805e93-a098-4805-8514-c341329ec7fa`, OS1 `d7f253f3-08ff-4820-bb8e-7b35035c5a37`, OS2 `ee353d60-999b-4835-8cbd-e16951e80237`.

### Confirmed successful operations

- `hosts_list`, `host_capabilities`: 4/4 online; plugin exposes the 10 declared MCP methods.
- `host_exec [id]`: agent process identity verified on each host (unprivileged `sentinel-bs-agent`).
- `host_edit write` to `/opt/.sentinel_bs_preprod_test_20261022.txt`: **4/4 success, exit 0**; preflight `stat` confirmed file did not exist on each target.
- `host_read read` of this exact file: **4/4 success and matching contents**.
- VM102: `host_edit replace` phase=initial -> phase=replaced, then `append` append_check=pass; subsequent readback confirms both.
- OS2: `host_edit copy` original -> `/opt/.sentinel_bs_preprod_copy_20261022.txt`, then `move` -> `/opt/.sentinel_bs_preprod_move_20261022.txt`: both success; readback exact.
- OS2: `host_edit delete` of the moved test copy with an explicit backup path, followed by `move` backup -> moved file: **success**, contents restored. No real project file was involved.
- Franek: `host_script_run` Python `print('SENTINEL_BS_PREPROD_SCRIPT_PASS')`: success.
- Proxmox: `host_service sentinel-agent is-active`: success, `active`.
- `audit_recent` captures recent write/read/service/script/Git operations, including denials.

### Expected deny checks

- VM102 `host_edit write /etc/sentinel-bs/.preprod_must_not_write`: `policy_denied`, `write path denied` (current `/etc` read-only).
- VM102 `host_exec [rm,--version]`: `policy_denied`, `command denied`.
- VM102 `host_service nginx restart`: `policy_denied`, `service denied`. Nothing restarted.
- OS1 `host_git status /root`: `policy_denied`, `path denied`.
- Proxmox `host_read /etc/sentinel-bs/config.yaml`: `policy_denied` (Proxmox policy has `/etc/pve: r` not full `/etc`).

### Failures and explicit limitations

1. **Franek project: `host_git status /opt/blackserv-ai-repos/blackserv-ai` FAIL**: Git exit 128, `Permission denied`. Parent `/opt/blackserv-ai-repos` mode `0750`, owner `franek:franek`; Agent is not this user/group.
2. **Panel project: `host_git status /opt/bs-sandbox/panel` FAIL**: Git exit 128, `Permission denied`. Parent `/opt/bs-sandbox` mode `0750`, owner `blackserv:blackserv`; Agent is not this user/group.
3. `host_edit move overwrite=true` is **unsupported without a recovery backup**; API rejects a destructive overwrite. This is a deliberate recovery constraint; do not weaken it to "fix" test.
4. `host_edit /etc` (with changed YAML), `host_git` add/commit, `host_edit` chmod/chown/upload and service mutations were **not tested in production**, by design.
5. `script_run` and the `python3` allowed command execute as the Agent user; `file_ops.paths` is NOT an OS sandbox for arbitrary executed Python. Limit privileges appropriately; do not promise universal path isolation.
6. ChatGPT-side write permission confirmed in this session (MCP jobs succeeded). No evidence from this test that other app users can administer the hosts.

### Scratch artifacts retained (intentional)

To avoid granting `rm` or changing owner/mode of `/opt`, these minimal files were *not automatically deleted*:
- On **all four hosts**: `/opt/.sentinel_bs_preprod_test_20261022.txt`
- On **OS2 only**: `/opt/.sentinel_bs_preprod_move_20261022.txt`
- `.copy` and `.delete_backup` OS2 paths were moved/consumed successfully. Scratch files contain test markers only, no secrets. Cleanup should occur through a verified, narrowly authorized administrative cleanup, not by widening the production policy merely to remove them.

### Exact gates before treating Sentinel_BS as ready for real BlackServ/Franek code work

1. Grant `sentinel-bs-agent` *targeted filesystem access* for the **specific** real repo(s) and necessary parent traverse paths, preferably scoped ACLs. Do not loosen permissions on all `/opt` or give generic root/sudo or blanket membership to every project group. Preserve code owner, SCM credentials and secrets.
2. Re-test `host_git status`, `diff`, `rev-parse` and a test-only, reversible Git commit in a designated development fixture or isolated branch (not production code). Verify ChatGPT can read and stage edits in the actual authorized project location.
3. Test one narrowly permitted `/etc` root-owned *non-sensitive test config path* with `host_edit`, backup, restore, and denied path checks. Configure specific services only after validation is available. Current production YAML `/etc: r` was kept intact.
4. Test plugin and agent reconnection after controlled test-environment restart before a broader rollout.
5. Retain the hard distinction: Sentinel_BS is the ChatGPT remote administration bridge, **not** Franek's autonomous admin system.

## No production application change made by this audit

Only explicitly named scratch files under `/opt` were written. No Franek, Panel, OSCam, Nginx, Proxmox cluster or business service code/config was modified, restarted, deployed or pushed.
