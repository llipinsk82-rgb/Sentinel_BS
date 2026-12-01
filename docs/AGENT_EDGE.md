# Unified external agent endpoint — candidate, not deployed

The existing public Hub panel and MCP retain their separate Cloudflare Access
audiences and authorization. Do not reuse their credentials in agent
installers. Existing private Linux agent connections remain unchanged.

A distinct machine-only HTTPS origin is proposed for new Windows and Linux
agents. It is a new security boundary, not a bypass of the existing Access
applications. It requires explicit network/security administrator approval
before publication. It exposes only the existing token-authenticated POST
/api/enroll and bearer-authenticated GET /agent/ws. It must not expose health,
host listing, policy control APIs, panel, MCP, or the Hub's raw listener.

The candidate renderer tools/render_agent_edge.py writes a new staged file,
never installs or reloads Nginx. It uses the existing HTTPS 443 listener, no
new inbound port on the proxy or target computers, and the existing
Cloudflare source allowlist. It requires a dedicated hostname-specific
Authenticated Origin Pulls (AOP) CA and matching origin server certificate.
AOP authenticates Cloudflare to the origin; the Hub still independently
authenticates every enrolled agent. The renderer has no Access bypass rule,
no shared agent secret, and no Cloudflare API credential. The owner does not
create Cloudflare service tokens when adding hosts.

The candidate includes TLS 1.2/1.3, mandatory origin client authentication,
strict SNI/Host matching, two exact routes, bounded request bodies, rate and
connection limits, header isolation and no-store responses. The Hub bounds
the unauthenticated WebSocket HELLO time and size. Do not deploy a public
route until the production-code regression and real TLS fixture pass.
Cloudflare must use an appropriate strictly verified origin TLS mode,
hostname-specific AOP, suitable WAF/rate limits, and no caching of agent
traffic. Verify the actual account plan and current configuration before
approval. Do not modify a zone-wide setting if that would affect other apps.

## Required production approval and preflight

Observed on 2026-12-01: agents.blackserv.eu has no DNS record; the deployed
hub.blackserv.eu vhost intentionally forwards only /panel/. The running Hub
release is 565afc3345b8d0e251bbca001a2399be3a19f330. The existing Cloudflare
source allowlist is present on the proxy and ends with deny all.
Neither the Cloudflare administrator browser session nor a Cloudflare
management connector was accessible in this chat.

Before publication, an authorized administrator must approve the distinct
machine-only ingress and set its DNS, TLS and AOP configuration once. Confirm
the intended hostname is unused, its certificate covers the hostname, AOP
uses a dedicated CA rather than a shared global Cloudflare certificate,
and the existing panel/MCP security and firewall remain unchanged. Handle
any private keys only through the approved administrative interface, never
in chat, logs, Git, installers, or agent downloads.

Stage the vhost and tested release; back up the existing proxy configuration
and Hub DB/config, validate nginx -t and rollback procedures. Deploy only
the tested exact release and the approved new vhost, verify the running
release, Hub health, all existing hosts, panel and MCP authorization, and
negative tests (no direct origin access, no admin routes). Test fresh
Windows and Linux enrollments from outside the LAN with locally entered
one-time tokens; verify independent identities, heartbeat and permitted
jobs. Publish the matching agent-download catalog only after the complete
network/release validation. Roll back the new vhost and catalog and restore
the prior Hub release if any gate fails. Never disable existing Access,
expose port 8780, or route through another protected app to evade a denial.

Official Cloudflare references:
- https://developers.cloudflare.com/ssl/origin-configuration/authenticated-origin-pull/set-up/per-hostname/
- https://developers.cloudflare.com/network/websockets/
