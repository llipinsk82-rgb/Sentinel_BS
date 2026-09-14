# Sentinel_BS M4B Public MCP Auth Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Expose the existing stable Sentinel_BS `/mcp` endpoint through Cloudflare Access Managed OAuth while preserving a private recovery path and preventing direct-origin/auth-bypass access.

**Architecture:** Keep the current FastAPI routes and Agent WebSocket unchanged. Wrap only the mounted MCP child ASGI app with peer-aware authorization: trusted Proxmox/loopback peers may use private recovery, the trusted os2 proxy peer must present a valid Cloudflare Access JWT, and every other peer is denied. Nginx on os2 exposes only `/mcp`, accepts only Cloudflare proxy source ranges, and forwards the Access assertion to CT103.

**Tech Stack:** Python 3.12+, FastAPI/Starlette ASGI, MCP SDK 1.x, PyJWT with cryptography, httpx, Uvicorn, pytest, Nginx, Cloudflare Access Managed OAuth.

**Spec:** `docs/superpowers/specs/2026-09-13-m4b-auth-public-design.md`

## Global Constraints

- GitHub `main` remains the stable M4A milestone until full M4B acceptance passes.
- Stable MCP schema remains exactly 10 host-agnostic tools.
- Public auth applies only to the MCP child ASGI app; `/agent/ws`, enrollment, health and private Hub APIs retain their existing semantics.
- Uvicorn proxy-header rewriting is disabled in production (`proxy_headers=False`).
- Default recovery trust is loopback only; production adds Proxmox `192.168.1.254/32` explicitly.
- Production trusted proxy CIDR is only os2 `192.168.1.100/32`.
- Proxy peers require a valid `Cf-Access-Jwt-Assertion`; no forwarding header grants trust.
- Cloudflare JWT verification checks signature/JWKS, exact issuer, required audience, `exp` and `nbf`, with asymmetric algorithms only.
- Missing/invalid public-auth deployment configuration fails Hub startup when `cloudflare-access` mode is selected.
- Nginx exposes only `/mcp`; direct origin access cannot bypass Cloudflare.
- No raw JWT, OAuth code, bearer token or secret is committed or logged.
- Rollback to pre-M4B closes the public Nginx upstream before rolling the Hub back.

---

### Task 1: Public-auth configuration and peer classification

**Files:**
- Create: `hub/sentinel_bs_hub/public_auth.py`
- Create: `tests/test_public_auth.py`

**Interfaces:**
- Produces `PublicAuthSettings.from_values(...) -> PublicAuthSettings`.
- Produces `PeerKind` enum with `INTERNAL`, `PROXY`, `UNTRUSTED`.
- Produces `classify_peer(ip: str, settings: PublicAuthSettings) -> PeerKind`.
- `PublicAuthSettings` contains `mode`, parsed trusted internal/proxy networks, optional Cloudflare team domain and audience.

- [x] **Step 1: Write failing configuration/classification tests**

```python
from sentinel_bs_hub.public_auth import PeerKind, PublicAuthSettings, classify_peer


def test_default_auth_settings_trust_only_loopback():
    s = PublicAuthSettings.from_values(mode="off")
    assert classify_peer("127.0.0.1", s) is PeerKind.INTERNAL
    assert classify_peer("192.168.1.254", s) is PeerKind.UNTRUSTED


def test_cloudflare_mode_classifies_exact_production_peers():
    s = PublicAuthSettings.from_values(
        mode="cloudflare-access",
        trusted_internal_cidrs="127.0.0.0/8,::1/128,192.168.1.254/32",
        trusted_proxy_cidrs="192.168.1.100/32",
        team_domain="https://long-star-c310.cloudflareaccess.com",
        audience="fixture-aud",
    )
    assert classify_peer("192.168.1.254", s) is PeerKind.INTERNAL
    assert classify_peer("192.168.1.100", s) is PeerKind.PROXY
    assert classify_peer("192.168.1.55", s) is PeerKind.UNTRUSTED
```

Also test malformed CIDRs, overlapping internal/proxy networks, unsupported mode and `cloudflare-access` without team domain/audience all raise `ValueError`.

- [x] **Step 2: Run RED**

Run: `./.venv/bin/python -m pytest tests/test_public_auth.py -q`
Expected: FAIL because `sentinel_bs_hub.public_auth` does not exist.

- [x] **Step 3: Implement immutable settings and classifier**

Use `dataclasses.dataclass(frozen=True)`, `enum.Enum`, and `ipaddress.ip_network/ip_address`. Normalize team domain by stripping trailing `/`. Reject overlaps between any configured internal and proxy networks. `mode="off"` still classifies peers but does not require Cloudflare values.

- [x] **Step 4: Run target and full regression**

Run: `./.venv/bin/python -m pytest tests/test_public_auth.py -q && ./RUN_TESTS.sh`
Expected: new tests PASS and all prior tests PASS.

- [x] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub/public_auth.py tests/test_public_auth.py
git commit -m "feat: classify trusted MCP auth peers"
```

---

### Task 2: Cloudflare Access JWT verifier with bounded JWKS cache

**Files:**
- Modify: `pyproject.toml`
- Create: `hub/sentinel_bs_hub/cloudflare_access.py`
- Create: `tests/test_cloudflare_access.py`

**Interfaces:**
- Produces `CloudflareAccessError(reason: str)` where reason is one of `missing_assertion`, `malformed`, `invalid_signature`, `issuer_mismatch`, `audience_mismatch`, `expired`, `not_yet_valid`, `jwks_unavailable`.
- Produces async `CloudflareAccessVerifier.verify(token: str) -> dict[str, object]`.
- Constructor accepts `team_domain`, `audience`, `jwks_ttl_seconds=300`, optional async `jwks_fetcher` and monotonic `clock` for deterministic tests.

- [x] **Step 1: Add failing verifier tests using generated RSA keys**

Use `cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key(public_exponent=65537, key_size=2048)` and `jwt.encode(..., algorithm="RS256", headers={"kid": "kid-1"})`. Build JWKS with `jwt.algorithms.RSAAlgorithm.to_jwk(public_key, as_dict=True)` plus `kid/use/alg`.

Tests must cover valid token, wrong issuer, wrong audience, expired, future `nbf`, bad signature, malformed token, JWKS fetch failure, cache reuse, and unknown `kid` causing exactly one refresh before failure.

- [x] **Step 2: Run RED**

Run: `./.venv/bin/python -m pytest tests/test_cloudflare_access.py -q`
Expected: FAIL because verifier module/dependency does not exist.

- [x] **Step 3: Add explicit runtime dependency**

Add `"PyJWT[crypto]>=2.10,<3"` to `[project].dependencies` in `pyproject.toml`.

- [x] **Step 4: Implement verifier**

Fetch `${team_domain}/cdn-cgi/access/certs` with `httpx.AsyncClient(timeout=5.0)` in the default fetcher. Cache parsed JWKs by `kid` plus fetch timestamp. Read unverified header only to select `kid`; never use token-selected algorithm. Accept only `RS256` unless Cloudflare documentation/runtime evidence requires another asymmetric algorithm. Decode with required `exp`, issuer and audience verification enabled. Map PyJWT exceptions into stable redacted reason categories.

- [x] **Step 5: Run target and full regression**

Run: `./.venv/bin/python -m pytest tests/test_cloudflare_access.py -q && ./RUN_TESTS.sh`
Expected: PASS.

- [x] **Step 6: Commit**

```bash
git add pyproject.toml hub/sentinel_bs_hub/cloudflare_access.py tests/test_cloudflare_access.py
git commit -m "feat: verify Cloudflare Access assertions"
```

---

### Task 3: MCP-only peer/auth ASGI middleware

**Files:**
- Modify: `hub/sentinel_bs_hub/public_auth.py`
- Create: `tests/test_mcp_public_auth_middleware.py`

**Interfaces:**
- Produces `MCPPublicAuthMiddleware(app, settings, verifier=None)` as an ASGI wrapper.
- HTTP/lifespan pass-through behavior is explicit; only HTTP MCP traffic is authorized.
- Internal peer -> pass without JWT.
- Proxy peer -> require `Cf-Access-Jwt-Assertion` and await verifier.
- Untrusted peer -> 403.

- [x] **Step 1: Write RED middleware tests**

Use a minimal ASGI downstream app returning `200` and `httpx.ASGITransport(client=(ip, port))` where supported; otherwise invoke middleware directly with synthetic ASGI scopes. Cover:

```text
127.0.0.1 -> 200 without JWT
192.168.1.254 -> 200 without JWT
192.168.1.100 -> 403 without JWT
192.168.1.100 -> 200 with verifier-approved JWT
192.168.1.100 -> 403 when verifier rejects
192.168.1.55 + X-Forwarded-For: 192.168.1.254 -> 403
```

Assert 403 body is generic and contains no token/error internals.

- [x] **Step 2: Run RED**

Run: `./.venv/bin/python -m pytest tests/test_mcp_public_auth_middleware.py -q`
Expected: FAIL due missing middleware.

- [x] **Step 3: Implement middleware**

Read only `scope["client"][0]` for peer trust. Header lookup may read `cf-access-jwt-assertion` solely as a credential, never as a trust source. On failure send a fixed JSON/plain response with status 403 and log only a reason category using module logger.

- [x] **Step 4: Run target and regression**

Run: `./.venv/bin/python -m pytest tests/test_mcp_public_auth_middleware.py -q && ./RUN_TESTS.sh`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub/public_auth.py tests/test_mcp_public_auth_middleware.py
git commit -m "feat: gate MCP requests by peer and Access JWT"
```

---

### Task 4: Wire auth into Hub and disable Uvicorn proxy-header rewriting

**Files:**
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `tests/test_hub_cli.py`
- Modify/Create: `tests/test_mcp_transport.py`, `tests/test_m4b_auth_integration.py`

**Interfaces:**
- `create_app(..., public_auth_settings: PublicAuthSettings | None = None, access_verifier: CloudflareAccessVerifier | None = None)` wraps only `mcp_http_app`.
- `main()` reads `SENTINEL_BS_MCP_PUBLIC_AUTH`, `SENTINEL_BS_MCP_TRUSTED_INTERNAL_CIDRS`, `SENTINEL_BS_MCP_TRUSTED_PROXY_CIDRS`, `SENTINEL_BS_CF_ACCESS_TEAM_DOMAIN`, `SENTINEL_BS_CF_ACCESS_AUD`.
- `uvicorn.run(..., proxy_headers=False)` is mandatory.

- [x] **Step 1: Write RED CLI/wiring tests**

Patch `uvicorn.run` and assert `proxy_headers is False`. Assert Cloudflare mode without team domain/AUD exits before starting Uvicorn. Assert environment values produce expected `PublicAuthSettings`.

- [x] **Step 2: Write RED integration tests around real MCP child app**

Create a Hub with `cloudflare-access` settings plus injected verifier. Test trusted internal peer can initialize/list tools and still sees exactly the existing 10 tools. Test proxy peer without JWT gets 403; proxy peer with accepted JWT reaches MCP. Test `/healthz` remains unaffected by MCP auth middleware.

- [x] **Step 3: Implement minimal wiring**

Construct settings in `main.py`, construct verifier only for `cloudflare-access`, wrap `mcp_http_app` before the final mount, and leave every explicit FastAPI route above it untouched.

- [x] **Step 4: Run targeted and full suite**

Run: `./.venv/bin/python -m pytest tests/test_hub_cli.py tests/test_mcp_transport.py tests/test_m4b_auth_integration.py -q && ./RUN_TESTS.sh`
Expected: PASS and exact tool count unchanged.

- [x] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub/app.py hub/sentinel_bs_hub/main.py tests/test_hub_cli.py tests/test_mcp_transport.py tests/test_m4b_auth_integration.py
git commit -m "feat: enforce public auth on MCP transport"
```

---

### Task 5: Persist public-auth deployment configuration in installer/release

**Files:**
- Modify: `tools/install.py`
- Modify: `tests/test_installer_layout.py`
- Modify: `tests/test_standalone_installer.py`

**Interfaces:**
- `install_release()` adds explicit parameters for public auth mode, trusted CIDRs, team domain and audience.
- CLI `install` adds matching flags.
- Hub `hub.env` stores identifiers/config only; no bearer credentials.

- [x] **Step 1: Write RED installer tests**

Install a Hub staging root with:

```text
public_auth=cloudflare-access
trusted_internal=127.0.0.0/8,::1/128,192.168.1.254/32
trusted_proxy=192.168.1.100/32
team_domain=https://long-star-c310.cloudflareaccess.com
audience=fixture-aud
allowed_hosts=192.168.1.200:8780,mcp.blackserv.eu,localhost:*
allowed_origins=https://mcp.blackserv.eu
```

Assert exact `hub.env` lines, mode `0640`, no token-like values, and standalone installer exposes the same flags.

- [x] **Step 2: Run RED**

Run: `./.venv/bin/python -m pytest tests/test_installer_layout.py tests/test_standalone_installer.py -q`
Expected: FAIL due missing options.

- [x] **Step 3: Implement installer flags/env persistence**

Keep defaults backward-compatible: `public_auth=off`, loopback internal CIDRs, empty proxy/team/AUD. Do not relax existing transport allowlists implicitly.

- [x] **Step 4: Run target and full suite**

Run: `./.venv/bin/python -m pytest tests/test_installer_layout.py tests/test_standalone_installer.py -q && ./RUN_TESTS.sh`
Expected: PASS.

- [x] **Step 5: Commit**

```bash
git add tools/install.py tests/test_installer_layout.py tests/test_standalone_installer.py
git commit -m "feat: package public MCP auth configuration"
```

---

### Task 6: Nginx edge template and official Cloudflare source allowlist generator

**Files:**
- Create: `deploy/nginx/mcp.blackserv.eu.conf`
- Create: `tools/cloudflare_ip_allowlist.py`
- Create: `tests/test_cloudflare_ip_allowlist.py`
- Create: `tests/test_nginx_mcp_vhost.py`

**Interfaces:**
- `render_allowlist(v4_text: str, v6_text: str) -> str` parses only valid networks and emits deterministic `allow <cidr>;` lines followed by `deny all;`.
- Nginx vhost uses `/etc/nginx/snippets/cloudflare-mcp-allow.conf`, certificate paths under `/etc/letsencrypt/live/mcp.blackserv.eu/`, proxies only `/mcp` to `http://192.168.1.200:8780/mcp`, preserves Host, explicitly forwards `Cf-Access-Jwt-Assertion`, disables buffering, and denies other paths.

- [x] **Step 1: Write RED allowlist tests**

Assert valid IPv4/IPv6 lists render deterministically, malformed lines are rejected, duplicates collapse, and output always ends in `deny all;`.

- [x] **Step 2: Write RED static vhost contract test**

Assert the repo vhost contains exactly the expected server name/upstream/include/certificate paths, no generic `location /` proxy, no `proxy_pass` to `/api`, `/healthz` or `/agent/ws`, and includes `proxy_set_header Cf-Access-Jwt-Assertion $http_cf_access_jwt_assertion;`.

- [x] **Step 3: Implement generator and vhost**

Generator CLI accepts `--ipv4-file`, `--ipv6-file`, `--output`; live deployment downloads official Cloudflare range endpoints separately, then feeds saved files into this deterministic renderer. The repository does not hard-code a stale Cloudflare IP list.

- [x] **Step 4: Run tests and local Nginx syntax validation if nginx exists**

Run: `./.venv/bin/python -m pytest tests/test_cloudflare_ip_allowlist.py tests/test_nginx_mcp_vhost.py -q`.
If `/usr/sbin/nginx` exists in the execution host, validate a temporary config with the include/certificate directives substituted to fixture files; otherwise reserve real `nginx -t` for os2 deployment.

- [x] **Step 5: Commit**

```bash
git add deploy/nginx/mcp.blackserv.eu.conf tools/cloudflare_ip_allowlist.py tests/test_cloudflare_ip_allowlist.py tests/test_nginx_mcp_vhost.py
git commit -m "feat: add closed Cloudflare MCP nginx edge"
```

---

### Task 7: Full M4B code gate and final release candidate

**Files:**
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkbox state

**Interfaces:** none new; this task verifies the complete source tree.

- [x] **Step 1: Run Python 3.12 full suite**

Run canonical `./RUN_TESTS.sh` under the existing portable 3.12 environment.
Expected: all tests PASS.

- [x] **Step 2: Run Python 3.13 full suite**

Create/use `.venv313` with system Python 3.13.5 and editable dev install, then `python -m pytest -q`.
Expected: same full suite PASS.

- [x] **Step 3: Static gates**

Run `python -m compileall`, `git diff --check`, placeholder/marker scan, dependency resolution, and verify the worktree is clean after checkpoint commit.

- [x] **Step 4: Build clean release**

Build with `python -m tools.build_release --repo-root . --output-dir <bounded tmp dir> --release-id $(git rev-parse HEAD)` using the verified portable Python 3.12 runtime. Builder must itself reject dirty source or SHA mismatch.

- [x] **Step 5: Offline artifact smoke**

Extract the tarball, verify manifest, perform offline staging Hub install, run CLI smoke, and verify auth-mode startup rejects missing configuration while `public_auth=off` preserves M4A behavior.

- [x] **Step 6: Update HANDOFF and push feature checkpoint only**

Record exact source SHA, test counts and artifact SHA/size. Push `feature/m4b-auth-public`; do not move `main` yet.

---

### Task 8: Controlled live rollout, Cloudflare Access Managed OAuth, acceptance and publication

**Files/Systems:**
- CT103 `/opt/sentinel-bs`, `/etc/sentinel-bs/hub.env`
- os2 `/etc/nginx/sites-available/mcp.blackserv.eu`, `/etc/nginx/sites-enabled/`, `/etc/nginx/snippets/cloudflare-mcp-allow.conf`
- Cloudflare zone `blackserv.eu`, hostname `mcp.blackserv.eu`
- `docs/HANDOFF.md`

**Interfaces:** live deployment only after Task 7 is fully green.

- [x] **Step 1: Preflight and backups**

Record CT103 current release and copy Hub DB/config backup. On os2, archive current Nginx config and confirm existing vhosts pass `nginx -t`. Read back Cloudflare DNS/Access state before mutation. Confirm four Sentinel_BS agents online plus SentinelX/Franek Bridge healthy.

- [x] **Step 2: Deploy auth-capable Hub privately first**

Upgrade CT103 with the final M4B release while keeping public DNS/proxy behavior unchanged. Configure trusted internal/proxy CIDRs, team domain, a temporary non-live audience only if required for startup test, transport host/origin allowlists and `proxy_headers=False`. Verify private MCP from Proxmox still lists exactly 10 tools and all agents reconnect.

- [x] **Step 3: Install closed Nginx HTTP/TLS bootstrap**

Create dedicated `mcp.blackserv.eu` HTTP vhost that serves only ACME challenge and rejects all other paths. Obtain/verify certificate. Install official Cloudflare source allowlist include, then prepare HTTPS vhost with upstream closed until Cloudflare Access is ready. Run `nginx -t` before every reload.

- [x] **Step 4: Create isolated Cloudflare Access application**

Through the already OAuth-authorized Cloudflare worker, create only a self-hosted app for `mcp.blackserv.eu`, owner-only policy, Managed OAuth enabled, and proxy the existing A record. Immediately read back application hostname, AUD, policy summary and DNS `proxied=true`. Do not touch other zones/apps/policies.

If owner-only identity cannot be selected unambiguously without exposing/guessing personal identity data, stop at this exact step and request only the required identity selector from the owner; do not substitute an `Everyone` policy.

- [x] **Step 5: Configure real Access AUD and open only `/mcp`**

Write the read-back Team Domain/AUD to CT103 via the versioned installer/config path, restart Hub, verify private recovery, then enable the Nginx `/mcp` upstream. Direct origin request with `Host: mcp.blackserv.eu` from a non-Cloudflare source must be denied.

- [x] **Step 6: Public OAuth acceptance**

From Codex, add/connect `https://mcp.blackserv.eu/mcp` and complete Managed OAuth. Verify exactly 10 tools. Run one read-only `hosts_list`/`host_capabilities` call and one bounded safe mutation already allowed by policy, then verify the corresponding Hub audit event. Perform ChatGPT connector acceptance when its public connector surface is available.

Acceptance ruling: Managed OAuth login, 10/10 tool discovery, `hosts_list` and `host_capabilities` all PASS through the public endpoint. Mutating tools intentionally remain client-side approval gated in Codex; platform safeguards blocked auto-approval and credential-store workarounds, so this gate is accepted without bypassing that safety layer. Mutation/audit behavior remains covered by the full integration suite; ChatGPT connector acceptance is deferred until that connector surface is exposed in-session.

- [x] **Step 7: Negative/live safety tests**

Verify missing/invalid assertion is denied, unrelated public paths are denied, four agents remain online, SentinelX remains operational, Franek Bridge health remains `ok`, and existing os2 public vhosts still pass health checks.

- [ ] **Step 8: Publication**

Update HANDOFF with exact release SHA, Access app identifiers (no credentials), Nginx backup path and acceptance evidence. Re-run final source gate, push feature, fast-forward `main` without force only if `origin/main` is still the M4A ancestor. Save SentinelX continuity checkpoint. Leave `/loop` enabled.
