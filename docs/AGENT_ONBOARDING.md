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
revision using the existing release builders. GitHub Actions is optional, not a release prerequisite. For a locally
verified release, record the exact clean Git HEAD and run the full relevant
Linux regression on OS2 and Windows regression on DELL against that revision.
Build both raw platform artifacts from that same revision, verify manifests
and SHA-256 of inner and outer packages, and retain an independently
recoverable Hub backup plus the previous known-good release. Before fleet
rollout, run actual Linux OTA/reconnect/failed-update rollback on a disposable
canary and Windows SCM upgrade/rollback in an isolated Windows environment;
never run the destructive Windows lifecycle smoke on the production DELL.
Record the actual results and release identities through Sentinel Project
Memory; a passing regression alone does not make an untested OTA stage PASS.
GitHub-hosted CI, if available, may provide additional evidence but must not
be silently substituted for these real acceptance checks. Do not use a
synthetic smoke-test release, a pull-request synthetic merge build or a
package of unknown provenance. On a development machine with the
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
Windows still does not support signed remote Policy Manager administration.
A LocalSystem Administrator agent on a lifecycle-capable release can perform
the verified Hub-driven update flow described below. Install only on machines
you control.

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
same recovery baseline. An owner-requested restart of SentinelBS itself is
queued through an independent one-shot SYSTEM scheduled task so stopping the
service cannot kill the executor before the matching start; restart of other
authorized services remains inline. No reboot recovery action or new privilege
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


## Verified cross-platform lifecycle update

The owner-only Update Agent form binds its submission to the displayed current
Hub release. The Hub derives the inner raw artifact SHA-256 from the
administrator-published package after verifying its outer catalog digest.
An outdated form, offline host, absent catalog or corrupt package must not
dispatch an update. The target agent must explicitly advertise
`lifecycle_update`.

A capable Linux agent receives a short-lived package-only download ticket on
its authenticated session. Its root helper accepts only the HTTPS origin
derived from the root-owned `agent.env`, verifies the outer and raw archive
SHA-256, stages the exact release and invokes the verified lifecycle installer.
Before cutover the installer persists the previous and target release in a
root-owned trial record. An independent systemd rollback guard survives the
agent restart. The new agent clears that trial only after an authenticated
post-cutover Hub handshake. If the exact target is not confirmed before the
trial deadline, the guard re-verifies and reactivates the exact previous
release. Confirmation and rollback use the same local lock so the deadline
cannot race a successful reconnect.

A LocalSystem Windows Administrator agent uses the same catalog and ticket
model. It verifies the outer package, raw Windows ZIP, manifest and exact
target release before scheduling the update. A SYSTEM Task Scheduler worker
runs independently of the SentinelBS service, performs the account-preserving
upgrade with `-ExpectedReleaseId`, waits for an exact target-release
confirmation from the reconnected agent, and invokes the installer's verified
rollback path if confirmation is absent. A previously staged exact release is
re-used only after its full manifest verifies. This flow does not promote the
service account or replace configuration.

Download tickets are not written to job audit records or release identity.
Downloads have bounded size and wall-clock time; redirects and environment
proxies are disabled. Older agents, hosts whose configured origin does not
serve the published package, and Linux network failures retain the explicit
pre-staged fallback. Upgrade the Hub first and do not enable
`lifecycle_update` on an existing host without an authorized policy change.


### Update verification and fleet rollout

Installer success is provisional. Local verification records whether the exact
target release completed its post-cutover handshake, while Hub telemetry must
also report that target from an online host with fresh telemetry. Missing,
stale or mismatched evidence raises/retains the update verification alert.

The owner-only fleet action selects only online, lifecycle-capable hosts whose
published package matches the running Hub release. It updates hosts
sequentially, issuing each download ticket just in time. The next host is not
touched until the previous host has locally verified the exact target and the
Hub sees fresh matching telemetry. Any failed, ambiguous or unconfirmed host
stops the rollout. A host already reporting the target is not blindly skipped
when its latest local-verification lifecycle record is missing or unverified.
