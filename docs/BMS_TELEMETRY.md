# BMS guest RAM telemetry

The Hub exposes `GET /api/bms/v1/hosts/{host_id}/telemetry` with the fixed
`bms:telemetry:read` scope. The credential is a dedicated opaque bearer with
the prefix `bms_` followed by a 43-character base64url secret. The Hub stores
only its SHA-256 digest in runtime configuration and uses a constant-time
comparison. Use the existing Agent host UUID as the selector. Each response
contains only `memory_total_bytes`, `memory_available_bytes`, `os_name`, and
`telemetry_updated_at`. Missing values are JSON null. An offline host can
return its last stored sample. Use the UTC timestamp and the BMS freshness
threshold before using the sample. Unknown, unlisted, disabled and revoked
hosts return 404. Responses use `Cache-Control: no-store`.

The production Hub defaults to 404 for `/api/hosts`. The
`--enable-local-inventory` flag is for isolated loopback diagnostics such as
the disposable Windows installer smoke. Production operators can use the
existing authenticated MCP or panel inventory. Enrollment, trust migration,
credential recovery and trust rotation continue to require their existing
route-specific tokens and proofs. API validation errors use a fixed response
body to avoid reflecting supplied credentials. The Hub's OpenAPI, Swagger and
ReDoc routes are disabled.

## Deployment prerequisites

1. Build the approved remediation SHA and verify its release manifest. Back up
   the current Hub environment and record the current release and reverse
   proxy configuration. Keep a recoverable prior release and verified Hub
   database backup. Preserve `SENTINEL_BS_MCP_RESPONSE_PROFILE=compact` and the
   current MCP, panel and Agent authentication settings.
2. Stage the [example Nginx vhost](../deploy/nginx/bms-telemetry.conf.example)
   on the **Hub host** with a private listener address, a dedicated DNS name,
   a matching certificate and full chain, and the BMS source allowlist.
   Route the listener through the private network. Keep the upstream on
   `127.0.0.1:8780`; verify the Hub is reachable on that loopback address.
   Reserve `127.0.0.3` on the Hub host for this proxy source. The Hub checks
   the actual TCP peer and accepts a single `X-Forwarded-Proto: https` set by
   this vhost. Keep Uvicorn proxy-header processing disabled and the listener
   inactive until the network and credential prerequisites are in place.
3. Verify effective Hub and Proxmox/firewall policy from an authorized BMS
   source, a disallowed LAN source and an external vantage. Allow BMS to reach
   only the private TLS listener. Restrict raw port 8780 to loopback and
   the established Agent and trusted proxy sources required by the existing
   deployment. Verify IPv4, IPv6 and any NAT rules. Keep Cloudflare and the
   existing MCP and panel vhosts in place.
4. Provision a fresh 32-byte random secret in the BMS credential store after
   approval. Prefix the base64url encoding without padding with `bms_`.
   Store the lowercase SHA-256 of the entire bearer value in the protected
   Hub environment as `SENTINEL_BS_BMS_TELEMETRY_TOKEN_SHA256`. Set
   `SENTINEL_BS_BMS_TELEMETRY_HOST_IDS` to the comma-separated, lowercase guest
   UUIDs approved for BMS. Both settings are required to enable telemetry.
   Keep the bearer out of URLs, shell history, process arguments and logs.
   Enable BMS hostname and certificate-chain verification using its trust
   store, and disable redirects for this request.
5. Validate Nginx, enable the private listener, then verify HTTPS with the BMS trust store. Check 401 for a
   missing or invalid bearer, 200 and the four fields for an allowed host,
   404 for an out-of-scope host and no response from the raw Hub port from
   the BMS source. Verify the running release, Hub health, Agent reconnects,
   authenticated enrollment and recovery in staging, and compact inventory
   and job responses from the existing MCP clients before BMS activation.

## Dedicated fleet inventory (optional)

`GET /api/bms/v1/fleet` uses the separate `bms:fleet:read` scope.
It returns at most 1000 enrolled hosts (including disabled and revoked
records) with only host ID, hostname, label, agent version, lifecycle
status and last-seen timestamp. It never returns telemetry, capability
lists, configuration, enrollment secrets or job data. No pagination,
query parameters or mutations are supported.

After the prerequisites above are verified, provision an independent
32-byte random credential with the prefix `bms_fleet_`. Store only its
lowercase SHA-256 digest in the protected Hub runtime environment as
`SENTINEL_BS_BMS_FLEET_TOKEN_SHA256`. Omit the variable to disable the
endpoint. The fleet and telemetry credentials cannot be interchanged.
Use the supported installer-compatible runtime configuration mechanism;
do not modify the existing MCP or Agent authentication settings. The
example private HTTPS vhost routes both dedicated scopes. Validate the
fleet response and all cross-scope refusals before enabling the BMS
consumer with `inventory_transport = "fleet"`.

For fleet-only rollback, stop BMS fleet polling, remove the fleet path
from the private ingress and remove the fleet digest, then restart the
Hub through the supported service procedure. Revoke the local fleet
credential. Preserve independently configured guest telemetry.

## BMS consumer compatibility

The existing BMS Sentinel snapshot polls `/healthz` and `/api/hosts` and expects
a nested inventory row. Before enabling guest RAM collection, update BMS
under its own rollout to poll the per-host route for each approved
`guest_hosts` mapping and adapt the flat fields for its memory normalizer.
Scope the bearer to those requests. Keep the Sentinel fleet-health source on
its own authorized contract. Check fresh, stale, unavailable and unmapped
guest readings, and preserve the Proxmox fallback. The RAM endpoint does not
supply swap, heartbeat, or full inventory.

## Rollback

Close the private ingress first and stop BMS polling. Remove both BMS Hub
settings and restart only the Hub to disable telemetry. Revoke the BMS
credential in its store. If the Hub release needs rollback, keep raw port
restrictions in place because the previous build serves unauthenticated
inventory there. Restore the verified pre-change environment and prior
release through the supported installer rollback, then verify the running
SHA, health, Agent sessions and authenticated compact MCP responses. Restore
the database backup only through the separate Hub disaster-recovery
procedure when database recovery is required.
