# Universal agent onboarding

The existing Hub enrollment API and per-host credentials are reused.
No new database or separate Windows Hub is needed. The owner-only Add host
page provides copyable installation commands for both x64 platforms, manual fallback downloads, SHA-256 hashes, and a one-time enrollment token
(valid 600 seconds). The token creates only one host. Existing signed Linux bootstrap supports an
exact retry of that same registration until the token expires. Windows rejects
replay. The host obtains its own identity via enrollment; the OS
selection chooses the installer, not a new authorization mechanism. The Hub
continues to authenticate each connection using its individually issued
credential. The label defaults to the actual hostname.

## Release and deployment

Build and verify the raw Linux and Windows packages from the same clean Git
revision using the existing release builders. Use the successful push run for that exact SHA, not a pull-request synthetic merge build. Do not use a synthetic smoke-test
release or a package of unknown provenance. On a development machine with the
project installed, assemble both raw artifacts:

```text
python -m tools.package_agent_downloads --windows RAW_WINDOWS_ZIP --linux RAW_LINUX_TAR_GZ --output NEW_STAGING_DIRECTORY --origin APPROVED_HTTPS_AGENT_ORIGIN
```

The output contains two outer packages plus catalog.json. Each package contains
the raw payload, local installation launcher and instructions. The endpoint is
explicitly selected by the administrator at publication, never inferred from
the panel hostname and never supplied by a browser parameter. The package
builder refuses a release mismatch, HTTP, embedded credentials, paths and
command-line injection in the origin. No Cloudflare secret or enrollment token
is present in a download. Copyable commands verify the outer SHA-256 automatically before extraction and execution. Manual downloads still require independent checksum verification.

After approval and end-to-end validation of the network path, publish the
packages under /opt/sentinel-bs/agent-downloads. The directory, its ancestors,
catalog and artifacts must be root-owned, not group/world writable or symlinked.
The catalog must match the actual running Hub release. Publish the catalog last;
retain previous release files and their catalog for rollback. The Hub
service has read-only access. Do not edit deployed packages in place. Keep manual downloads and token generation owner-only, retain the existing Origin/CSRF checks and no-store response policy. A separate short-lived HMAC download ticket is issued only by the authenticated owner action and binds the exact release, OS, origin and SHA-256. It authorizes only package retrieval and expires after 600 seconds or a Hub restart. It never contains an enrollment credential. The machine endpoint requires this ticket in the Authorization header; query-string tokens are rejected. Downloads verify the catalog SHA-256
before serving; a corrupt/missing package fails closed. The dashboard does not
claim the new download path is ready when the catalog is absent. Legacy
enrollment for already staged Linux hosts remains available without a catalog.

## Operator experience

1. Open Add host in the authenticated panel, select Windows or Linux x64,
   choose the permission preset, and choose Generate install command.
2. Copy the generated command into Windows PowerShell or Bash on the target.
   It downloads the package over HTTPS, checks SHA-256, extracts it into a
   temporary directory and invokes the local installer. Windows requests UAC;
   Linux uses curl or wget, tar, sha256sum and sudo when not already root. Do not share the command: it contains
   a scoped temporary download ticket, not the enrollment token.
3. Paste the separately displayed enrollment token into the installer's local
   prompt. If either ticket expires, generate a new command and token.
4. Return to Hosts; verify ONLINE, actual hostname, telemetry and a permitted job.

Manual package downloads remain a fallback. Monitoring is diagnostic-only
on both platforms. Standard is the default: Windows has bounded workspace
access and declared service status; Linux has the signed, read-only
diagnostic and declared-service preset. Windows Administrator requires an
explicit owner confirmation in the panel and installs as LocalSystem.
Linux Administrator uses the existing root helper for explicitly privileged
commands, including a privileged Bash shell. The agent service remains
unprivileged, with its original systemd hardening. No sudoers entry or password
is needed for delegated commands. Invoke the configured command directly
(e.g. host_exec argv ["id", "-u"]), not through sudo. Scripts requiring root
use the explicitly authorized Bash command; host_script_run remains disabled
in this preset. Custom policies remain separately managed. Do not claim
Windows signed remote policy support.
Existing installations are not automatically changed by this selection.
Windows does not yet support signed remote Policy Manager administration or
Hub-driven lifecycle updates. Install only on machines you control.

## Network release gate

The panel and MCP public routes remain protected and unchanged. The agent
origin must be reachable by both operating systems through verified HTTPS/WSS
without opening inbound ports on hosts. The previously prepared private TLS
ingress is a private-network-only option, not a public ingress. Do not publish
the catalog using the current panel hostname merely because its certificate
works: the existing proxy does not expose agent routes. Reusing panel/MCP
credentials in downloadable clients is not acceptable. The separately approved machine-facing ingress must expose only the existing enrollment and WebSocket routes plus GET /api/agent-download/linux and /api/agent-download/windows, preserving mTLS/AOP, Cloudflare ACLs, rate limiting, no query strings, and header isolation. Deploy the Hub and matching catalog before activating the new Nginx route. A real installation of both platform packages must pass through
that endpoint before declaring production ready.


## Service recovery

Linux Hub and Agent retry unexpected exits with a 10-second delay and no
permanent systemd start-rate lockout. An explicit service stop remains a stop.
Windows SCM recovery restarts the managed SentinelBS service after failures,
with 5/15/60 second delays, a 24-hour failure-count reset and recovery enabled
for error exits reported to SCM. Install and upgrade/rollback enforce this
same recovery baseline. No reboot action, external command or new privilege
is granted. Existing rotating Windows logs remain limited to four 1 MiB files.
Network reconnects use the existing agent backoff. Service recovery does not
replace signed policy rollback or verified OTA.


## Health alerts

The Hub checks enrolled hosts every 30 seconds after a 60-second startup
grace period. It raises persistent, deduplicated alerts for offline/stale
heartbeats (60 seconds), primary disk below 10% free (clears at 15%), and
declared services reported inactive/failed. Missing or stale telemetry does
not clear a disk/service alert. Disabled/revoked hosts clear active alerts.
The Alerts panel lists active issues, recent transitions, and unsuccessful lifecycle-update history; ChatGPT/Codex
can query the existing audit_recent tool with operation="health_alert".
No new external service or outbound notification credential is needed.
This is a persistent in-panel/MCP alert feed, not push delivery.


## Native Windows YAML editor

Windows agents advertise a separate runtime configuration feature on their
existing authenticated session. The owner panel displays the native YAML
without converting Windows drive paths or argument rules into Linux rules.
An already installed LocalSystem agent can validate, compare the expected
SHA-256, save using a same-volume atomic rename with verified DACL preservation,
keep a uniquely named previous-config backup, and hot-reload capabilities.
Monitoring/Standard virtual-account services may display but cannot save
through this path; no service account or ACL escalation is performed.
This is the existing owner-authorized runtime configuration path, not
signed/root-attested Policy Manager. Older Windows agents need an upgrade
before these features appear. The ten public MCP tools stay unchanged.


## Staged Linux lifecycle update

The existing owner-only Update Agent form binds its submission to the
displayed current Hub release. The Hub derives the inner raw archive SHA-256
from the administrator-published Linux package after verifying its outer
catalog digest. An outdated form, offline host, absent catalog or corrupt
package must not dispatch an update. The agent requires an explicitly enabled lifecycle_update capability.
A capable Linux agent that connects over its configured WSS endpoint can
receive a short-lived package-only download ticket through its authenticated
session. Its root helper accepts only the HTTPS origin derived from its
root-owned agent.env, verifies the outer and raw archive SHA-256, stages both
in a private temporary directory, and invokes the existing verified
lifecycle installer. The ticket is not saved in the job audit or included
in the update identity. Downloads have a bounded size and wall-clock timeout;
redirects and environment proxies are disabled. Older agents, hosts whose
configured origin does not serve the published package, and network failures
retain the explicit pre-staged mode. Upgrade Hub first; do not enable
lifecycle_update on an existing host without an authorized policy change.
This path does not yet implement Windows OTA, fleet rollout, or automatic
rollback after a failed reconnect.


### Update verification

The last lifecycle operation is displayed separately from its verification.
A successful installer result is provisional until post-install telemetry
reports the exact target release and the host is online with fresh telemetry.
After 120 seconds, the health monitor raises an alert if confirmation is
missing or a different release is reported. A later healthy target release
clears the alert. Old or stale telemetry, offline agents, and successful
installer exit alone never authorize a fleet rollout. This is detection,
not yet automatic rollback.


Windows account-preserving upgrades can supply `-ExpectedReleaseId` with the
exact published release ID in addition to the trusted raw bundle SHA-256.
A mismatched release is rejected before switching the service; a previously
staged exact release may be re-used only after its full manifest verifies.
This mode does not promote the service account or replace configuration.


### Linux rollback guard

Before an enabled Linux lifecycle update selects the verified target, the
root helper verifies the current release and arms one independent transient
systemd timer (540 seconds, covering the update and reconnect budgets).
The new running release confirms the guard only after authenticated Hub
hello and capability publication. If it never confirms, the timer invokes
the official rollback installer for the exact previous release; it does
not bypass configuration compatibility checks. Failed rollback retains
the marker for diagnosis. An update that never selected the new release
disarms the guard. This timer survives agent/helper restart, not a machine
reboot; after reboot an unresolved marker requires operator verification.


Windows account-preserving upgrades support `-RequireReconnect` in addition
to the exact release ID. The native installer records an administrator-only
nonce and target, starts the new service and waits for the actual running
agent to acknowledge an authenticated Hub connection. If it does not
reconnect within the bounded timeout, the existing SCM rollback restores
the previous service command without changing account, identity or YAML.
The disposable native CI smoke deliberately stops its fixture Hub to
exercise this path. This local installer path is not yet remote Windows OTA.


### Windows remote OTA

An existing managed LocalSystem installation may explicitly enable
`features.lifecycle_update: true` in native YAML, then reconnect to the
Hub. The agent negotiates the Windows-specific OTA path only when its
installed runtime, protected managed roots, state and pinned WSS origin
are consistent. The owner panel selects the Windows catalog package;
the agent verifies outer/inner hashes and exact target, then schedules
one independent, non-recurring LocalSystem task. It invokes only the
verified account-preserving installer and rechecks both staged hashes.
A successful job means handoff scheduled, not upgrade verified; fresh
target telemetry and the native reconnect guard confirm installation.
The task removes its large staging payloads and active marker after
successful installation or successful rollback, retaining a result log.
Unknown task-start or failed restoration retains evidence and blocks a
second update. No promotion of a Standard/Monitoring service is performed.
Older agents require one normal upgrade before enabling OTA. A power
loss during the native installer transaction may require manual recovery.


### Owner fleet updates

Updates allows the owner to select a subset or all eligible online agents
and explicitly choose the first canary. The persistent rollout uses the
existing Hub database and jobs; it pins the published release, package
hash and origin for every selected host. It dispatches one update at a time.
Fresh target telemetry plus a second newer heartbeat after a 30-second
healthy dwell is required before proceeding. Offline/stale/incompatible
agents are excluded, and a failed update, changed catalog or unhealthy
previously verified host stops the plan. The owner can stop dispatch of
remaining hosts; an already dispatched update is not forcibly interrupted.
The ten public MCP tools are unchanged. No plan runs until the owner
explicitly starts it through the authenticated panel.
