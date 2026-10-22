# Sentinel_BS — 6 host profiles deployed and acceptance (2026-10-22)

Sentinel_BS is exclusively ChatGPT's remote administration bridge; Franek is a separate, future autonomous admin system on VM102.

## Delivered — six live hosts, not just committed YAML

| Host | Agent label | Role | Active commands | Service policies | Agent runtime | Config path |
|---|---|---|---:|---:|---|---|
| VM102 | franek | BlackServ AI source and services | 38 | 5 | 0f11d837 | /etc/sentinel-bs/config.yaml |
| VM100 | os1 | basic host | 36 | 3 | 4e415cd | /etc/sentinel-bs/config.yaml |
| VM101 | os2 | BlackServ Panel, OSCam, Nginx, Unbound | 43 | 8 | 0f11d837 | /etc/sentinel-bs/config.yaml |
| physical | proxmox | Proxmox administration | 39 | 6 | 4e415cd | /etc/sentinel-bs/config.yaml |
| CT103 | hub | Hub + Agent + OpenAI tunnel | 34 | 3 | ef053dd | /etc/sentinel-bs/config.yaml |
| CT104 | proxy | Nginx reverse proxy | 38 | 3 | 0f11d837 | /etc/sentinel-bs/config.yaml |

Source profiles: config/production/{franek,os1,os2,proxmox,hub,proxy}.yaml on feature/m5b-policy-manager.

Profiles were validated using actual Sentinel_BS ConfigManager, policy_manager_compatible=True for 6/6. Existing four profiles were installed atomically with root:sentinel-bs-agent mode 0640; root-only backup before first rollout: /root/sentinel-bs-profiles-20261022/<label>.yaml.before on each existing host. OS2 also has os2.before-nginx-root.yaml. CT104 has proxy.before-nginx-root.yaml.

### Per-host adaptation

- Franek: added service definitions for blackserv-franek-runner, franek-bridge, franek-git-push (status only) and blackserv-cto-bridge; enabled installed jq, rsync, wget. Missing pytest/ruff/uv/node/npm/npx were commented OFF rather than falsely advertising installation. Default python3 on the Agent is 3.11, while blackserv-ai pyproject requires >=3.12. Python 3.12 exists in /opt/sentinel-bs/current/venv/bin/python but is NOT a configured Franek development venv. This is a separate setup need; no app/environment packages installed on VM102.
- OS1: only available OS diagnostics and conservative vm100-bootstrap/qemu guest service status; missing dev tools OFF.
- OS2: nginx /etc/nginx subtree rw, Nginx syntax root-backed, relevant Panel, oscam-panel, oscam-expiry, health-watch, unbound, docker systemd services; source /opt rw. Not all optional dev programs are installed; missed ones OFF.
- Proxmox: allowed select pct/qm/pvesh/pvesm commands as structured policy; pveproxy/pvedaemon/pvestatd/pve-cluster/backup service controls; /etc read-only, /etc/pve read-only; no unrestricted sudo or / rw.
- CT103: Hub native release was NEVER overwritten or upgraded just to add Agent. Agent and privileged-helper/socket systemd units provisioned from the **already installed** ef053dd release. Agent config added under the existing /etc/sentinel-bs; directory ACL grants only execute (traverse) to sentinel-bs-agent; existing Hub owner/group/env modes retained. Hub and tunnel remained active. Agent enrolled separately with a one-time token from Hub SQLite. Root-only backup /root/sentinel-bs-agent-onboarding-backup/.
- CT104: separate Agent was installed via verified official 0f11d83 release, SHA256 eb4a4f7e3643ad73e4d2b63accd6ba1a597595736c45b1ac73e4cc913020b544, with source policy proxy.yaml and internal Hub WS. Agent enrollment with one-time token; nginx and agent both active. /etc/nginx rw; /etc/letsencrypt r; /var/www rw.

### Live acceptance through exact native ChatGPT plugin

- hosts_list SIX online with expected command/service counts.
- host_service is-active: CT103 Hub, CT103 tunnel, CT104 Nginx, OS2 oscam-panel, VM102 franek-runner and Proxmox pveproxy: all success with exit code zero and text active.
- CT104 host_read /etc/nginx/nginx.conf PASS; host_edit created a hidden, non-included marker in /etc/nginx with privileged root write PASS, subsequently removed only that marker using verified root console access. CT103 /etc write outside allowed scope correctly denied.
- Nginx syntax via structured root-backed nginx -t rule on OS2 and CT104: BOTH SUCCESS/exit 0. Previous non-root nginx -t on CT104 failed reading root-owned nginx snippet; fixed in YAML with narrowly scoped structured command, no broad sudo.
- No Nginx reload/restart, no Panel/OSCam/Franek production restart, no database schema modification or secrets displayed.

### Scope/limitations to preserve

1. The source owner's SentinelX YAML with `agent.preferred_profile: full`, `file_ops: / rw` and broad `sudo` is not directly compatible with Sentinel_BS. Sentinel_BS keeps exactly 10 fixed MCP tools independent of host count; tool permissions come from each Agent's YAML.
2. The newly enrolled CT103/CT104 were enrolled through **trusted internal LAN HTTP using one-time enrollment tokens, but without Policy Manager root attestation**. Hub SQLite shows trust-attestation key binding only for OS1 among six existing hosts. Actual ChatGPT operations do work on new hosts, but **root-attested panel YAML apply/save to CT103/CT104 is NOT accepted or proven**. Separate scoped root trust migration would be needed if owner wants that precise browser workflow. Do not claim all UI operations passed.
3. Co-located Hub+Agent in CT103 share a release pointer at /opt/sentinel-bs/current. Any Hub upgrade must verify both Agent and Hub after cutover; do NOT invoke generic agent installer over CT103's already installed release, which could replace Hub/current. Keep backup and existing services.
4. OS1/Proxmox agents retain their existing 4e415cd release and must not be declared identical version to VM102/OS2/CT104.
5. CT105 mx1 mail server exists but owner asked to add CT103 and CT104; CT105 remains unmodified.
6. Running arbitrary code via python3/script_run is under Linux Agent privileges and not hard-confined by file_ops.paths. No broad sudo enabled and no blanket / rw.
7. Build tools for the actual Franek Python>=3.12 project still need a dedicated, correctly permissioned dev venv; modifying YAML cannot install pytest/Ruff.
