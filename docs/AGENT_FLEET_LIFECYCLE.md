# Sentinel BS Agent release and rollout

Agent and Hub release IDs are Git SHAs identifying their respective installed
artifacts. An authenticated Agent session has passed the Hub's wire-envelope
validation for protocol v1. A distinct build SHA on the Hub is expected after a
Hub-only update. The catalog declares the Agent release and wire protocol.
The optional `upgrade_from` list names exact, tested predecessor releases.
Release SHAs have no ordering. An unlisted SHA can still be protocol-compatible.
The panel displays an update warning for a declared upgrade path or an Agent
version below the supported minimum.

The main dashboard and MCP fleet inventory omit revoked hosts. The dashboard's
Revoked hosts disclosure links to individual historical records. The
host audit and credential invalidation remain available by host ID as before.

## Release prerequisites

1. Obtain explicit owner authorization for each production scope, including the
   Hub deployment, the selected Agent canary and the subsequent fleet rollout.
2. Build the production revision from a clean checkout after integration. Use
   the tested Linux x86_64 portable archive and Windows x64 raw ZIP from that
   same Git SHA. Verify SHA-256, native Windows installer and SCM smoke, Linux
   installed manifest, offline start, upgrade from each listed predecessor
   and rollback after an unconfirmed trial. Keep the prior verified release
   available on both platforms. CI packages use a reserved test origin.
3. Assemble a fresh catalog from the verified raw bundles. Repeat
   `--upgrade-from` for every approved full predecessor SHA. Use the existing
   production Agent HTTPS origin after verifying its TLS trust, reachability and
   ticket handling from both platforms.

   ```bash
   python -m tools.package_agent_downloads \
     --linux "$LINUX_RAW" --windows "$WINDOWS_RAW" \
     --output "$STAGING_CATALOG" --origin "$AGENT_ORIGIN" \
     --upgrade-from "$TESTED_PREDECESSOR"
   ```

4. Verify the generated outer hashes against the files. Stage both archives in
   `/opt/sentinel-bs/agent-downloads` as root-owned, readable regular files.
   Keep the directory and all ancestors root-owned and non-writable by group
   or others. Retain the previous catalog and artifacts. Publish a checked
   `catalog.json` last by atomic rename on the same filesystem. The new
   catalog may be prepared off-host and must never be writable by the Hub.
5. On the Hub, verify a recoverable SQLite backup and `PRAGMA quick_check`,
   back up the runtime environment and any unit overrides, verify the last
   known good Hub manifest and record the service and fleet baseline. Drain
   running lifecycle jobs and policy applies. Upgrade through the official
   installer using the verified Linux release root.

   ```bash
   sudo "$RELEASE_ROOT/runtime/bin/python3.12" -B "$RELEASE_ROOT/install.py" \
     upgrade --role hub --source "$RELEASE_ROOT"
   ```

## Canary and automatic rollout

Use one explicitly approved non-cohost Agent with an independent console,
verified local rollback, current authenticated heartbeat, x86_64, no active
work and negotiated `lifecycle_download_v1`. Its installed SHA must be a
tested predecessor and it must advertise `lifecycle_update`. Keep the Hub
cohost and any infrastructure outside the authorized rollout excluded.
The protected Agent download route and one active Hub process are required.

Set `SENTINEL_BS_AUTO_OTA_CONFIG=/etc/sentinel-bs/auto-ota.json` in a
root-owned systemd drop-in for `sentinel-bs-hub.service` when deploying the
Hub. Keep the setting outside the installer-managed `hub.env`, whose parser
accepts a fixed set of fields. Preserve existing overrides and leave the approval file
absent until the owner authorizes a campaign. The worker polls only this
local approval file between attempts. Subsequent campaigns and exclusions
can be changed without restarting the Hub.

Create the following JSON as a root-owned regular file readable by the Hub
service account (for example `root:sentinel-bs-hub`, mode 0640). Publish it
by atomic rename in the same directory. The Hub and other service accounts
must lack write access to the file and all ancestor directories.

```json
{
  "release_id": "<full-catalog-agent-sha>",
  "canary_host_id": "<canonical-enrolled-canary-uuid>",
  "authorized_hosts": ["<canonical-enrolled-canary-uuid>"],
  "excluded_hosts": []
}
```

For canary-only authorization, list only the canary in `authorized_hosts`.
Use `excluded_hosts` for holds that take precedence over authorization. Confirm `systemctl is-active sentinel-bs-hub.service`,
`GET /healthz` returns 200 with protocol 1, the Hub binary resolves to the
intended release, and both MCP profiles retain their expected responses.
Check the active fleet denominator and compare its states with the baseline.

The Hub validates both packages before starting. It uses short-lived
download tickets and the existing per-host OTA permission. The canary must
complete its installer job and deliver a fresh authenticated heartbeat with
the exact target after local rollback-guard confirmation. The worker also
requires another canary heartbeat at least 15 seconds after verification
before dispatching the next Agent. Verify the local Agent service is active
(`systemctl is-active sentinel-bs-agent.service` or
`(Get-Service SentinelBS).Status`), its identity is unchanged, and the health
of critical monitored services is at baseline. Inspect the Hub audit for
`fleet_auto_update` and the referenced `lifecycle_update` job. If rollout is
separately approved, add only the approved eligible follower IDs to
`authorized_hosts`, clear any holds explicitly withdrawn by the owner and
publish the replacement approval file in the maintenance window. The same
verified canary and package hashes are reused.

The worker updates one eligible host at a time using the same verification
gate. Offline and busy hosts are reconsidered when eligible. A failed or
unverified attempt stops the campaign for that target SHA across Hub restarts.
An interrupted Hub wait can resume only with the same successfully verified
job. Linux and Windows local OTA guards restore the previous release if the
new Agent fails to confirm the trial. A later fault after the guard has
confirmed the trial requires operator recovery. The audit records a fresh
heartbeat from the previous release when observed after failure. Manual
owner-confirmed fleet and single-host updates remain available, including
the single-host override for a separately reviewed transition.

## Existing Agents without OTA

Treat missing capability or missing download negotiation as a policy or
runtime prerequisite. Keep the host excluded until the owner authorizes a
host-local change. Verify the Agent's current revision, installer/guard
availability, effective policy and live service configuration from its
console. Archive the current config, identity, environment and current
release reference in a root-only backup. Preserve enrollment and credentials.
Check that the configured `wss://` endpoint ends in `/agent/ws` and that its
HTTPS origin matches the catalog origin, including the port if specified.
Verify trusted TLS and the ticketed package route from the enrolled host.

On a standalone Linux host already running OTA-capable code, change only
`features.lifecycle_update` from its disabled/default value to `true` using
the authorized policy workflow. For locally managed YAML, validate the
candidate with the installed Agent's
`sentinel_bs_agent.config.ConfigManager(Path(candidate)).load()`, compare
the parsed policy to the backup and retain its file owner and mode when
installing it. Use the signed policy workflow when it owns the effective
configuration. Restart the Agent once in the approved window to renegotiate
download support. Verify the same host ID, an active service, fresh heartbeat
and that only the lifecycle capability changed. If code or the required
helper is missing, use the verified installer `upgrade --role agent --source
"$RELEASE_ROOT"` from the independent console before the capability change.
For a Hub-cohosted Agent, the Hub and Agent can share a release pointer. Use
the coordinated Hub upgrade path and keep the cohost outside unattended OTA.

## Stop and rollback

Move the campaign approval JSON out of its configured path to stop new
dispatches. Preserve the file for audit. A local trial already in progress is managed
by its own rollback guard. Confirm the affected host's installed SHA, active
service and fresh authenticated heartbeat before any retry. If the local
guard cannot restore service, recover from the independent console with the
verified previous release.

```bash
sudo "$RECOVERY_ROOT/runtime/bin/python3.12" -B "$RECOVERY_ROOT/install.py" \
  rollback --role agent --release-id "$PREVIOUS_AGENT_SHA"
sudo "$RECOVERY_ROOT/runtime/bin/python3.12" -B "$RECOVERY_ROOT/install.py" \
  rollback --role hub --release-id "$PREVIOUS_HUB_SHA"
```

Apply only the command for the affected role. On Windows, verify the
protected install state's `previous.id` and its manifest match the expected
known-good release. Run the verified `install_windows.ps1 -Action Rollback`
from an elevated independent console. Verify active service, unchanged
identity/configuration, old release heartbeat and restored normal jobs. If
rolling back the Hub, also restore its previous catalog atomically and
recheck health, audit, active inventory and both MCP profiles. Do not copy
an old database over the live database to clear a rollout failure. Retain
revocation and audit history. Retry through the documented manual override
after the cause is resolved or approve a new exact release for automation.
