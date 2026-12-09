# Independent DNS-only agent ingress — staged candidate

Owner created the distinct DNS-only hostname agents-direct.blackserv.eu.
Public 443 is routed to the existing Proxy, not OS2. Use the existing
Nginx, private Hub upstream and a public-CA certificate for the new name.
No change to existing Cloudflare AOP, WAF, Access, protected hostname,
legacy tuner configuration, panel/MCP or private ingress is permitted.

The renderer stages a separate public machine service. Public network
traffic is not covered by Cloudflare proxy protection on this hostname.
Its security model relies on verified server TLS, enrollment tokens,
per-agent bearer authentication, scoped short-lived release-bound download
tickets and rate/connection limits using the actual peer IP. Strip all
non-allowlisted client headers; reject query strings, mismatched Host/SNI,
wrong methods, noncanonical paths and application requests over legacy TLS.
Only POST /api/enroll, GET /agent/ws and GET /api/agent-download/{linux,windows}
are available. Never forward administrative endpoints or expose the Hub port.
Do not copy Cloudflare credentials or use another host to reach protected routes.

Before enabling the new endpoint:
1. Verify exact DNS, valid public-CA certificate, effective firewall/NAT,
   default vhost and TLS behavior on shared 443. Back up live Proxy config.
2. Run isolated TLS/route and actual Hub authorization regressions. Check
   invalid credentials fail, valid credentials work, and no admin paths
   reach Hub. Validate rate limits and spoofed-header isolation.
3. Stage and validate Nginx config, including existing host routing and
   protocol regressions. No reload if the checks fail.
4. Verify real external TLS and backend denial for unauthorized requests;
   then test valid owner-generated download tickets and fresh isolated
   enrollment. No credential disclosure, no fabricated owner identity.
5. Rebuild matching outer installation packages for the new origin.
   Their installer origins and catalog binding must match. Existing
   agents and OTA origin validation are not silently changed; plan each
   migration with verified reconnect and rollback. Do not weaken origin
   binding. Keep prior catalog and original ingress available.
6. Respect the remaining native Windows acceptance gate before claiming
   production completion or merging the release to main.
