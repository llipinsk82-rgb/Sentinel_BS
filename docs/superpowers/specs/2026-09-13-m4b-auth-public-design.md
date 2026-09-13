# Sentinel_BS M4B — Public MCP Auth & Cloudflare Access Design

Date: 2026-09-13
Status: design approved in chat; written source-of-truth pending final review gate

## 1. Goal

Expose the existing Sentinel_BS MCP endpoint at `https://mcp.blackserv.eu/mcp` for ChatGPT/Codex and other standards-compliant MCP clients without exposing the private Hub directly or creating a second authentication system.

M4B keeps the existing private control plane intact and adds a public authentication edge:

```text
MCP client (ChatGPT/Codex)
        |
        | OAuth 2.x / Managed OAuth
        v
Cloudflare Access
        |
        | proxied HTTPS + Cf-Access-Jwt-Assertion
        v
os2 / nginx (192.168.1.100)
        |
        | private HTTP, preserves Host and Access JWT
        v
CT103 Sentinel_BS Hub (192.168.1.200:8780)
        |
        +-- validates Cloudflare Access JWT for proxy-originated requests
        +-- keeps direct private recovery path from Proxmox/localhost
        +-- exposes the existing stable 10-tool `/mcp` contract
```

## 2. Non-goals

M4B does NOT:

- replace Cloudflare Access with a custom OAuth authorization server,
- create user/password management in Sentinel_BS,
- expose agent WebSocket or Hub database publicly,
- expose `/api/hosts`, `/healthz`, enrollment or other Hub APIs through the public vhost,
- remove the private recovery path,
- remove SentinelX or Franek Bridge fallback planes,
- change the stable 10-tool MCP schema,
- broaden host policy or privileged helper permissions.

## 3. Existing production baseline

- GitHub `main` M4A closure: `fb30158e76b1c37968c10b00e346ee289a417932`.
- Hub: CT103 `hub.blackserv.eu`, `192.168.1.200:8780`.
- Public reverse proxy: VM101/os2 `192.168.1.100`, Nginx 1.22.1, public 80/443 DNAT from `135.125.222.94`.
- DNS `mcp.blackserv.eu` currently resolves to the public origin IP and is not yet treated as an authenticated public MCP endpoint.
- Four production agents are enrolled and normally online: os1, os2, franek, proxmox.
- Final M4A fleet release: `6926930081a2e57bef049aad4746801ee6500529`.
- MCP SDK is pinned to `mcp>=1.12.4,<2`; M4A tested with `mcp 1.30.0`.

## 4. Authentication architecture

### 4.1 Cloudflare Access is the public authorization server

Use a Cloudflare Access self-hosted application for `mcp.blackserv.eu` with Managed OAuth enabled. Access handles browser login, MFA/identity-provider policy and the OAuth flow required by non-browser clients.

The Hub does not issue public OAuth tokens.

### 4.2 Origin JWT validation is mandatory

For requests forwarded by os2/Nginx, the Hub requires `Cf-Access-Jwt-Assertion` and validates it locally.

Validation requirements:

- token is present,
- signature validates against Cloudflare Access JWKS at `<TEAM_DOMAIN>/cdn-cgi/access/certs`,
- `iss` equals the configured Cloudflare Access team domain,
- `aud` contains the configured Access Application Audience (AUD) tag,
- standard time claims are valid (`exp`, and where present `nbf`),
- accepted signing algorithms are restricted to Cloudflare-supported asymmetric algorithms; no `none` and no caller-selected symmetric fallback,
- validation failure is fail-closed with HTTP 403 and no internal details or token content in logs.

The application must explicitly depend on `PyJWT[crypto]` rather than relying on MCP SDK transitive dependencies.

### 4.3 JWKS behavior

JWKS is fetched over HTTPS from the configured team domain and cached in-process. The verifier refreshes keys on cache expiry and once on an unknown `kid`; a fetch/parse failure does not convert into allow. There is no persistent copy of access tokens.

### 4.4 Private recovery path

Authentication decision is based on the raw TCP peer IP from ASGI/socket state, never on caller-controlled `X-Forwarded-For`. Production Hub startup explicitly disables Uvicorn proxy-header rewriting (`proxy_headers=False`), so `scope["client"]` cannot be rewritten from `X-Forwarded-For`/`X-Forwarded-Proto`.

Trusted unauthenticated internal MCP peers in M4B:

- `127.0.0.0/8` / `::1`,
- Proxmox management IP `192.168.1.254/32`.

Trusted public reverse proxy peer:

- os2 `192.168.1.100/32`.

Rules:

1. direct request from explicitly configured recovery CIDR -> MCP allowed without Cloudflare JWT;
2. request from configured proxy CIDR -> valid Cloudflare Access JWT required;
3. request from any other peer -> deny;
4. `X-Forwarded-For`, `CF-Connecting-IP` and similar headers never grant trust by themselves.

The recovery list is configuration, not hard-coded business logic, and defaults fail-closed except loopback.

Defense in depth at the CT103/network layer permits TCP/8780 only from the four known production agent addresses (os1 `192.168.0.100`, os2 `192.168.1.100`, franek `192.168.2.100`, Proxmox `192.168.1.254`) plus loopback/local container traffic as required. This network allowlist does **not** grant MCP recovery trust to os1/franek; application-layer peer classification still allows unauthenticated MCP only from loopback and Proxmox.

## 5. Hub configuration

New Hub environment/config values:

```text
SENTINEL_BS_MCP_PUBLIC_AUTH=cloudflare-access
SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS=127.0.0.0/8,::1/128,192.168.1.254/32
SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS=192.168.1.100/32
SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN=https://<team>.cloudflareaccess.com
SENTINEL_BS_CF_ACCESS_AUD=<application-aud-tag>
SENTINEL_BS_MCP_ALLOWED_HOSTS=127.0.0.1,localhost,192.168.1.200:8780,mcp.blackserv.eu
SENTINEL_BS_MCP_ALLOWED_ORIGINS=https://mcp.blackserv.eu
```

Secrets are not placed in Git. Team domain and AUD are identifiers rather than bearer credentials, but still remain deployment configuration because they are environment-specific.

If `cloudflare-access` mode is enabled and team domain/AUD are missing, Hub startup fails rather than silently disabling auth.

## 5.1 Implementation boundary in the current Hub

The current Hub mounts `mcp_server.streamable_http_app()` as the final catch-all ASGI application after the explicit FastAPI routes. M4B should preserve that structure and wrap **only the MCP child ASGI app** with a dedicated peer/auth middleware before `app.mount("/", ...)`.

This keeps `/agent/ws`, enrollment, health and internal API semantics unchanged and avoids accidentally applying Cloudflare user auth to agent credentials. Startup configuration validation belongs in Hub configuration/main wiring; JWT verification belongs in the MCP-only middleware/verifier unit.

## 6. Request scope

Public Nginx vhost proxies only MCP-required paths to the Hub. It must not become a generic proxy to CT103.

Publicly reachable through `mcp.blackserv.eu`:

- `/mcp` and MCP transport requests below that endpoint,
- Cloudflare/Access discovery paths are served by Cloudflare at the edge, not proxied as arbitrary Hub paths.

Not publicly proxied:

- `/api/*`,
- `/healthz`,
- `/agent/ws`,
- enrollment routes,
- any future admin/panel routes unless separately designed and authenticated.

## 7. Nginx/os2 edge

Create a dedicated vhost for `mcp.blackserv.eu`; do not edit existing application vhosts except shared snippets where explicitly required.

### 7.1 Certificate bootstrap

Before Cloudflare proxy is enabled, the HTTP vhost exposes only the ACME challenge directory and rejects/returns a non-service response for every other path. Obtain the TLS certificate without ever proxying MCP unauthenticated.

### 7.2 HTTPS vhost

The HTTPS vhost:

- accepts only official Cloudflare proxy source ranges once proxy mode is enabled,
- proxies only `/mcp` to `http://192.168.1.200:8780/mcp`,
- preserves `Host: mcp.blackserv.eu`,
- explicitly sets the upstream `Cf-Access-Jwt-Assertion` from the header received on the Cloudflare-originated request (no generic header inheritance is relied upon),
- does not use `X-Forwarded-For`, `CF-Connecting-IP`, or other client-controlled forwarding metadata to authorize recovery access,
- uses HTTP/1.1 and disables response buffering where required for MCP streaming,
- has bounded connect/read/send timeouts suitable for long MCP calls,
- denies all unrelated locations,
- passes `nginx -t` before reload.

Direct Internet access to the origin IP must not provide an alternate path around Cloudflare Access.

Official Cloudflare IP ranges are sourced from Cloudflare and rendered into a dedicated include file; they are not copied from an untrusted source.

## 8. Cloudflare configuration

Only after Hub validation and the closed Nginx vhost are deployed:

1. Ensure `mcp.blackserv.eu` DNS record is proxied through Cloudflare.
2. Create a dedicated self-hosted Access application for `mcp.blackserv.eu`.
3. Policy: allow only the owner's intended identity/account; require the configured identity-provider controls/MFA where available.
4. Enable Managed OAuth for the Access application. No self-managed Cloudflare OAuth client is created for Sentinel_BS; standards-compliant MCP clients use Access discovery/Managed OAuth.
5. Read the Team Domain and Application Audience (AUD) tag and configure them on CT103.
6. Restart Hub using the normal versioned release/installer path.
7. Validate public OAuth from concrete MCP clients (Codex and ChatGPT where available), including the RFC 8707 resource parameter/discovery flow and their loopback/browser callback behavior.

Cloudflare configuration is isolated to this hostname/application; existing BlackServ domains and Access policies are not broadened.

## 9. Codex worker

VM101/os2 has Codex CLI 0.154.0. The official Cloudflare plugin/MCP has been OAuth-authorized and can be used as a controlled worker for Cloudflare inventory/configuration.

Use it with explicit task constraints and verification:

- read-only inventory may run autonomously,
- write operations must match this M4B spec exactly,
- every Cloudflare write is followed by an independent read-back/health check,
- Codex is not allowed to redesign M4B or broaden scopes/policies on its own,
- Git/source changes remain in the Sentinel_BS M4B worktree, not arbitrary root paths on os2.

## 10. Failure and rollback

### Hub auth code failure

A rollback from M4B to a pre-M4B Hub release is **ordered**: first put the `mcp.blackserv.eu` Nginx vhost into a closed maintenance state (`503`/disabled upstream) and verify the public endpoint no longer reaches Hub tools; only then rollback CT103 `/opt/sentinel-bs/current` to the previous verified release. Re-opening the public vhost requires an auth-capable Hub release. Private agents and private recovery MCP remain available during the public maintenance window.

### Nginx failure

Remove/disable only `mcp.blackserv.eu` vhost and reload after `nginx -t`. Existing os2 vhosts stay untouched.

### Cloudflare/Access failure

Disable the dedicated `mcp.blackserv.eu` application/record or return DNS to the pre-M4B state. Because the origin vhost is Cloudflare-only and the Hub proxy path requires Access JWT, rollback does not create an unauthenticated public MCP endpoint.

### Identity provider outage

Public clients fail closed. Proxmox private recovery path remains available.

## 11. Observability and audit

- Hub audit records MCP tool activity as already implemented.
- Auth failures log reason categories only (`missing_assertion`, `invalid_signature`, `issuer_mismatch`, `audience_mismatch`, `expired`, `untrusted_peer`), never raw JWTs.
- Nginx access logs must not log authorization headers or JWT assertion contents.
- Cloudflare Access provides edge authentication/policy logs.

## 12. Test strategy

### Unit tests

- peer CIDR classification,
- missing JWT -> deny for proxy peer,
- malformed token -> deny,
- wrong issuer -> deny,
- wrong audience -> deny,
- expired/not-yet-valid -> deny,
- bad signature -> deny,
- valid JWT -> allow,
- internal trusted peer -> allow without JWT,
- spoofed forwarding headers from untrusted peer -> deny,
- auth mode with missing deployment config -> startup failure,
- JWKS cache and refresh-on-unknown-kid behavior.

### Integration tests

- real ASGI/FastMCP request with trusted internal peer,
- real ASGI/FastMCP request through simulated proxy peer + signed test JWT/JWKS,
- stable 10-tool schema unchanged,
- Uvicorn proxy-header rewriting is disabled and spoofed forwarding headers cannot alter the peer classification,
- existing private M4A MCP integration remains green.

### Live acceptance

Before declaring M4B complete:

- private MCP from Proxmox still works,
- direct public origin bypass is blocked,
- unauthenticated public `https://mcp.blackserv.eu/mcp` is denied/starts Managed OAuth rather than reaching tools,
- authenticated Codex OAuth MCP client lists exactly 10 tools; ChatGPT OAuth MCP acceptance is also performed when the public connector surface is available,
- read-only tool call works end-to-end,
- one controlled mutation tool call works and is audited,
- expired/invalid auth is rejected,
- all four agents remain online,
- SentinelX and Franek Bridge remain healthy,
- final code gate passes Python 3.12 and 3.13.

## 13. Publication gate

M4B is published to GitHub `main` only after:

- full tests green,
- Hub release built from a clean Git HEAD,
- CT103 upgraded and private recovery verified,
- Nginx vhost verified and rollback copy recorded,
- Cloudflare Access Managed OAuth verified from a real MCP client,
- HANDOFF records exact release SHA, Cloudflare application identifiers needed for operations (never credentials), Nginx backup path and acceptance evidence.

Until all gates pass, GitHub `main` remains the stable M4A milestone.
