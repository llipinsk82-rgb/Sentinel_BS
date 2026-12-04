# Sentinel_BS Windows agent (x64)

The Windows backend is based on production Hub commit 565afc3 and uses the same authenticated Hub protocol as Linux. The existing Linux agent and signed authority machinery are retained. The Windows backend does not negotiate signed Policy Manager, remote policy save, or Linux lifecycle updates; YAML is administrator-managed locally. The local SCM lifecycle installer is independent of Linux deployment. It is
separate from SentinelX. Windows operations enforce the local YAML policy;
unrestricted interpreters and elevated Unix helpers are disabled by default.
The service runs as the dedicated virtual account NT SERVICE\SentinelBS,
not LocalSystem or the interactive administrator.

## Build and validate

From a clean Git checkout on Windows x64, with Python 3.13 x64:

```powershell
python -m pip install -e ".[dev]"
python -m pytest -q
python -m tools.build_windows_release --output C:\temp\sentinel-bs-release
```

The builder verifies the official Python 3.13.16 embeddable ZIP SHA-256,
exports the exact Git revision, builds a Windows wheelhouse with pinned
runtime versions and embeds the runtime. No system Python is required on
the target. The ZIP hash must be obtained through a trusted release channel;
a matching hash from the same untrusted source is not authentication.

## Install

Use a trusted copy of tools/install_windows.ps1 from the tested revision.
Run it in an elevated Windows PowerShell 5.1 session. Replace the bundle
path, trusted hash and Hub address with actual deployment values:

```powershell
.\tools\install_windows.ps1 -Action Install -Bundle C:\temp\sentinel-bs.zip -SHA256 <64-hex-hash> -HubUrl https://hub.example.org
```

The installer prompts for an enrollment token without echoing it. Use
-Config to supply an operator-reviewed profile before the first install.
The default profile allows hostname, whoami, ipconfig /all, workspace
files and read-only EventLog status. Script execution is off.
HTTP enrollment is accepted only with -AllowLoopbackHttp and only for
loopback testing. Confirm the actual production Hub enrollment and WSS
routes before deploying.

The installer creates protected application and state roots in Program Files
and ProgramData. The service can read runtime/configuration, read its
protected identity and write logs/workspace. Service privileges follow its
Windows access token; a YAML rule does not elevate the OS account.

## Lifecycle

```powershell
.\tools\install_windows.ps1 -Action Upgrade -Bundle C:\temp\new-release.zip -SHA256 <64-hex-hash>
.\tools\install_windows.ps1 -Action Rollback
.\tools\install_windows.ps1 -Action Uninstall
```

Upgrade and rollback verify release file hashes, retain identity/configuration
and restore the old SCM command if starting the next version fails. A running
SCM state is not proof of Hub connectivity; after every change, verify the
host's heartbeat and a policy-approved job in the Hub. Uninstall removes the
service only; data and releases are intentionally retained. A second fresh
install over retained data is refused. Failed first-install directories are
also preserved for operator diagnosis rather than silently deleted.
The lifecycle smoke uses a disposable GitHub-hosted Windows runner and a
local temporary Hub; it never contacts production.


## Local Windows security boundaries

The default profile uses exact argument vectors (`allowed_argv`), not a
subcommand prefix. For example, `allowed_argv: [[]]` allows no arguments.
Legacy `allowed_subcommands` permits additional arguments; use it only where
that is intentional. Unrestricted executables and interpreters execute with
the service account's OS authority; YAML is not an application sandbox.
Git is disabled in the default profile. Enable it only for trusted
repositories and configurations: Git hooks, filters and local config can
execute subprocesses with the service account's permissions.

Files use conventional local Windows paths. Reparse points, hard-linked
files, device paths, alternate data streams and ambiguous Windows names are
refused. Ancestor directory handles prevent renaming while file operations
are active; reads verify the final handle path and link count before reading.
Append/replace are bounded and use atomic replacement. Keep writable roots
dedicated to the agent's service account; don't share them with untrusted
local writers. Windows ACLs remain the primary OS security boundary.

The current backend does not advertise signed remote policy management.
Use administrator-managed local YAML, and test an updated configuration
before replacing the current one.


## Transport and production onboarding

Production enrollment and runtime require certificate-verified HTTPS/WSS.
The client rejects redirected endpoints and disables automatic HTTP and
WebSocket environment proxies. Plain HTTP/WS is restricted to literal
loopback addresses for isolated tests. Do not pass enrollment values as
command-line arguments or through chat; use the installer console prompt.

Production check on 2026-12-01 from DELL: the existing public Hub returns
HTTP 403 to unauthenticated agent routes, and the internal 192.168.1.200:8780
health request timed out. Do not weaken Cloudflare Access, open a plaintext
port or bypass enrollment. A separately authorized, TLS-protected agent
ingress (or authenticated private transport with verified TLS) is required.
The owner must generate a one-time enrollment token in the existing
authenticated enrollment UI and enter it locally.

The agent publishes Windows OS/version/architecture, CPU count, RAM,
system-drive space, uptime, local policy counts and its running release
when installed. This is ordinary authenticated agent telemetry, not signed
policy attestation. Signed remote policy and Linux lifecycle operations
remain unsupported by the Windows backend.

## Windows file operation support

Text read/write/append/replace, stat, bounded list, and SHA-256 checked inline
binary upload/download are supported. Upload refuses existing destinations
unless overwrite is explicitly requested. Windows mode values in metadata
are Python's portable stat representation, not NTFS access-control lists.
Bounded case-insensitive filename search and directory project snapshots are
supported. Content search and Git statistics in project snapshots are not
implemented. Bounded copy, same-volume move without overwrite, and delete-to-explicit-backup are supported. chmod and chown are currently unsupported; the agent returns an explicit failure rather than substituting
another operation. File writes use atomic replacement in the agent's dedicated
workspace; do not use that workspace for files requiring distinct custom ACLs.


## Private TLS agent ingress (candidate, not installed)

Keep the existing public panel and MCP routes unchanged. The optional renderer
`tools/render_agent_ingress.py` creates a separate Nginx HTTP-context
configuration on an explicitly chosen private IPv4 address and dedicated
port. It refuses wildcard/public binds, broad public CIDRs, and malformed
configuration values. The only forwarded routes are POST /api/enroll and
GET /agent/ws. The Hub continues to validate enrollment and per-host
credentials. The renderer does not install, reload, or edit live Nginx.

Before any deployment, the operator must approve the dedicated private
transport (authenticated VPN), source subnet, DNS name and verified TLS
certificate, and firewall restrictions. Do not expose the new port through
public NAT, Cloudflare Access exceptions, or a public proxy. Verify the actual
network route from the enrolled Windows computer. The TLS certificate must
match the private DNS hostname and be trusted by Windows/Python.

Deployment gate: stage the rendered file, verify nginx configuration syntax,
back up the affected site/configuration, confirm no existing listener
conflict and no public route, then reload only the approved proxy. Test denied
routes and disallowed peers as well as verified HTTPS enrollment and WSS.
Rollback removes only the staged dedicated ingress and reloads the previous
configuration. The existing public panel and MCP must remain healthy.


## Regression gate

The original production SHA 565afc3 was tested as a diagnostic baseline in
GitHub Actions runs 46603180210 and 46610480816. Its pre-existing root-trust
and historical-profile failures were recorded, not silently skipped. The
candidate was repaired separately; run 46610480816 confirmed both candidate
Linux jobs and both candidate Windows jobs passed. The old baseline is not a
release artifact and is no longer rerun on every push. The candidate Linux
3.12/3.13 suite, Windows 3.12/3.13 suite, and real Windows service lifecycle
smoke remain mandatory, without continue-on-error. The Linux suite requires
the actual Nginx and OpenSSL ingress fixture to be present.
