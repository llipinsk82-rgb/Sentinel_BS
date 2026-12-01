# Universal agent onboarding

The existing Hub enrollment API and per-host credentials are reused.
No new database or separate Windows Hub is needed. The owner-only Add host
page provides the two x64 packages, their SHA-256 hashes, and a one-time token
(valid 600 seconds). The token creates only one host. Existing signed Linux bootstrap supports an
exact retry of that same registration until the token expires. Windows rejects
replay. The host obtains its own identity via enrollment; the OS
selection chooses the installer, not a new authorization mechanism. The Hub
continues to authenticate each connection using its individually issued
credential. The label defaults to the actual hostname.

## Release and deployment

Build and verify the raw Linux and Windows packages from the same clean Git
revision using the existing release builders. Do not use a synthetic smoke-test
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
is present in a download. Operators must verify the outer SHA-256 against the
authenticated panel before extraction and execution.

After approval and end-to-end validation of the network path, publish the
packages under /opt/sentinel-bs/agent-downloads. The directory, its ancestors,
catalog and artifacts must be root-owned, not group/world writable or symlinked.
The catalog must match the actual running Hub release. Publish the catalog last;
retain previous release files and their catalog for rollback. The Hub
service has read-only access. Do not edit deployed packages in place. Keep
downloads and token generation owner-only, retain the existing Origin/CSRF
checks and no-store response policy. Downloads verify the catalog SHA-256
before serving; a corrupt/missing package fails closed. The dashboard does not
claim the new download path is ready when the catalog is absent. Legacy
enrollment for already staged Linux hosts remains available without a catalog.

## Operator experience

1. Open Add host in the authenticated panel, download Windows or Linux x64.
2. Verify the checksum and extract into a trusted directory. Windows requires
   elevated Windows PowerShell 5.1; Linux requires a compatible x86_64 systemd
   distribution and sudo. Run the included launcher.
3. When prompted, generate the one-time token in Add host, select the OS and
   paste the token into the installer locally. Do not share secrets in chat.
4. Return to Hosts; verify ONLINE, actual hostname, telemetry and a permitted job.

Linux starts with a small monitoring/diagnostics profile and signed policy
bootstrap over verified HTTPS. Windows starts with its existing bounded local
YAML policy and dedicated virtual service account. Windows does not yet support
signed remote policy administration or Hub-driven lifecycle updates. Git and
unrestricted interpreters are disabled by default on new hosts. Expanding
privileges requires an explicit approved policy change.

## Network release gate

The panel and MCP public routes remain protected and unchanged. The agent
origin must be reachable by both operating systems through verified HTTPS/WSS
without opening inbound ports on hosts. The previously prepared private TLS
ingress is a private-network-only option, not a public ingress. Do not publish
the catalog using the current panel hostname merely because its certificate
works: the existing proxy does not expose agent routes. Reusing panel/MCP
credentials in downloadable clients is not acceptable. A separately approved
machine-facing ingress and its security checks remain required before live
onboarding. A real installation of both platform packages must pass through
that endpoint before declaring production ready.
