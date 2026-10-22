# Sentinel_BS — CT105 (mx1.blackserv.eu) mail host onboarding
Date: 2026-10-22

## Purpose
Seventh host in ChatGPT's Sentinel_BS MCP fleet. Do not confuse this agent with Franek's autonomous architecture. CT105 serves production Stalwart Mail on Debian GNU/Linux 12 and must be treated as a mail server, not a software-build host.

## Audited state
- Proxmox LXC CT105 `mx1.blackserv.eu`, 192.168.1.202/24 via 192.168.1.254, Debian 12; root filesystem 9.8 GB with ~7.7 GB available, 2 GiB memory.
- `stalwart.service` active; `docker.service` active; `postfix.service` inactive/disabled (NOT primary mail service).
- Relevant listeners TCP 22/25/443/465/993/3000/8080 plus high-numbered port. Did not restart or reconfigure any of them.
- `/etc/stalwart`, `/var/lib/stalwart` and `/var/log/stalwart` owned by stalwart:stalwart and 0750; do not relax Unix permissions, so ChatGPT cannot read actual mailboxes by default.
- CT105 could ping Hub 192.168.1.200 but initially HTTP to :8780 timed out because CT103 UFW had an explicit source-IP allowlist and lacked .202. Added **only** `ufw allow from 192.168.1.202 to any port 8780 proto tcp comment "Sentinel_BS CT105 MX1 agent"`; CT105 -> Hub /healthz subsequently HTTP 200. No public Internet port opened.
- Source profile `config/production/mx1.yaml`, exact source commit `9929169d87fffb3c74df8bba09b74530bb55900a`. Verified with live Sentinel_BS ConfigManager: managed-compatible, 32 commands, 5 read-only path rules, 4 service rules. Stalwart/Docker/Postfix expose ONLY status/is-active/is-enabled (no restart/start/stop). Agent self-restart allowed. No `/var/lib/stalwart` file access, root/sudo, arbitrary system /rw.
- Release archive `sentinel-bs-0f11d8371a52-linux-x86_64.tar.gz` SHA256 `eb4a4f7e3643ad73e4d2b63accd6ba1a597595736c45b1ac73e4cc913020b544` was pushed to CT105 and SHA verified. Official `install.py install --role agent --config /root/sentinel-bs-mx1.yaml --hub-ws-url ws://192.168.1.200:8780/agent/ws --hub-http-url http://192.168.1.200:8780 --defer-enrollment` completed, config valid, Stalwart and Docker remained active.

## Remaining one-time enrollment (not yet completed)
OpenAI safety checks blocked remote tool-driven creation/forwarding of the one-time Hub enrollment secret. No token or credentials were printed, moved to chat, or saved in an external file. The Agent is staged but `sentinel-bs-agent.service` is inactive/disabled; `/etc/sentinel-bs/identity.json` absent. Hub still reports 6 enrolled hosts at the end of the automated phase. **Do NOT claim 7/7 until owner performs enrollment and ChatGPT verifies.**

1. In owner's browser, sign in to `https://hub.blackserv.eu/enroll`, choose **Generate enrollment token** (token 600-second expiry). Do not share it in chat.
2. On Proxmox shell: `pct enter 105`.
3. Execute this single interactive command; secret input is read from TTY, not logged:

```bash
bash -c 'read -rsp "MX1 enrollment token: " T </dev/tty; printf "\n"; printf "%s\n" "$T" | /opt/sentinel-bs/current/venv/bin/sentinel-bs-agent enroll --identity-path /etc/sentinel-bs/identity.json --hostname mx1.blackserv.eu --hub-http-url http://192.168.1.200:8780 --token-stdin; RC=$?; unset T; if [ "$RC" -eq 0 ]; then chown sentinel-bs-agent:sentinel-bs-agent /etc/sentinel-bs/identity.json && chmod 0600 /etc/sentinel-bs/identity.json && systemctl enable --now sentinel-bs-agent && systemctl is-active sentinel-bs-agent; else exit "$RC"; fi'
```

This intentionally uses the known-working internal LAN HTTP enrollment path, same as CT103/CT104. It does not add root-attested Policy Manager trust; root-attestation can be separately addressed with properly verified TLS if needed.
4. ChatGPT must then run native `Sentinel_BS.hosts_list` (expect 7/7), `host_capabilities(mx1)`, `host_service stalwart is-active`, `host_service docker is-active`, and a denied test for writing /var/lib/stalwart to ensure protection. Avoid mail service restart or test SMTP sending.

## Cautions
- `script_run` runs code under isolated Agent Unix identity; `file_ops` does not sandbox arbitrary Python. Do not give the Agent `stalwart` group or generic root privileges.
- Existing CT103/104 were enrolled without Hub-side attestation bindings; assume CT105 will also lack that until a root-trust migration. Never confuse managed-profile compatibility with attestation.
- This setup is **staged but pending enrollment**, not production-accepted as an online host yet.

## FINAL LIVE ACCEPTANCE — 2026-10-22, after owner enrollment

**This section supersedes the previous 'pending enrollment' status above.** Owner generated the ten-minute single-use token using the repaired web form `https://hub.blackserv.eu/panel/enroll`, entered it privately through Proxmox Shell, then successfully enrolled CT105. The CLI confirmed host ID `eb841976-caf8-438a-9ea4-19db43ccc0dd`, systemd unit enabled and `active`. The enrollment token appeared in a screenshot in ChatGPT, but was already consumed by the successful enrollment; never reuse or print it in documentation.

Direct **native ChatGPT Sentinel_BS MCP** final checks: `hosts_list` returned **7/7 online**, with CT105 label `mx1`, hostname `mx1.blackserv.eu`, release `0f11d8371a5210df5ff9f48c402230d1140a8ed1`, 32 allowed commands, 5 allowed path rules, 4 managed services. `host_capabilities` showed `exec, files, heartbeat, script_run, services` (Git intentionally OFF).

Actual `host_service is-active` jobs: Stalwart **PASS**/`active`, Docker **PASS**/`active`, Sentinel Agent **PASS**/`active`, all exit code 0. Negative security test `host_read stat /var/lib/stalwart` resulted **policy_denied: path denied** (mailbox storage remains excluded). No mail service configuration was modified or service restarted as part of verification.

Two dashboard warnings on MX1 are explained by panel implementation `_host_warnings` in `hub/sentinel_bs_hub/panel/views.py`: (1) `Service postfix is inactive`, expected because actual mail stack is Stalwart; (2) `Agent release differs from Hub` because MX1 is `0f11d83` while Hub is `ef053dd`. Neither implies failed email delivery. Do NOT start postfix or force a hub upgrade to merely silence these warnings. Future UX improvement could distinguish optional/disabled services from health-critical services and use version compatibility instead of exact release equality.

The web enrollment form previously failed on POST with HTTP 403 despite GET 200. Diagnosis: strict Origin validation combined with Nginx `Referrer-Policy: no-referrer` resulted in non-matching Origin, while GET and owner authentication worked. Owner updated CT104 to `Referrer-Policy: same-origin`; `nginx -t` PASS and reload active; temporary diagnostics removed. User's subsequent screenshot shows successful token generation. This change preserved Cloudflare Access and CSRF validation.

**Final state:** MX1 registered and working; fleet **7/7 ONLINE**, MX1 read-only mail posture preserved. No further enrollment required.
