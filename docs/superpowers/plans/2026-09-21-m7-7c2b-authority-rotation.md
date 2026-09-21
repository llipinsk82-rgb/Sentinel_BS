# M7 Task 7C2b Hub Policy-Authority Rotation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Rotate the Hub policy-authority key across an existing trusted fleet one host at a time without a fleet-wide cutover, generic dual trust, Agent-credential trust replacement, or loss of crash recovery.

**Architecture:** Reuse the existing 7C2 trust-rotation ledger and per-host `authority_generation`. Add one durable Hub authority-campaign state plus a bounded dynamic keyring that exposes only the canonical signer and, while a campaign is staged, exactly one next signer. Per-host cutover is authenticated by the unchanged host attestation key and the currently pinned authority; local Agent pin switches before Hub CAS, so unresolved rotation is fail-closed. Campaign promotion updates durable canonical state first; the key loader selects seeds by cryptographic key id rather than filename, so the subsequent idempotent current/next/previous file normalization is crash-safe and the old signer is never restored to ordinary use after promotion.

**Tech Stack:** Python 3.12/3.13, Pydantic v2 strict models, Ed25519/cryptography, SQLite `BEGIN IMMEDIATE`, FastAPI, existing Sentinel_BS root trust filesystem primitives, pytest.

**Spec:** `docs/superpowers/specs/2026-09-21-m7-trust-rotation-design.md`

## Global Constraints

- Agent credential alone cannot mint, stage, activate, abort, recover, inspect, replace, or clear either trust anchor.
- `authority_generation` is `1` for existing bound trust and advances exactly `+1` only after Hub activation; accepted generations never decrement.
- During a campaign ordinary Hub signing may use only the host's persisted authority id, from a bounded set of canonical current + one staged next signer.
- Generic `old OR new` authority verification for ordinary policy operations is forbidden. Previous keys are recovery material only.
- New enrollments use the canonical authority until campaign promotion; after promotion they use the new canonical authority immediately.
- Mutation tokens are host-scoped, short-lived `1..600s`, and exact mutation retries stop after token expiry.
- Read-only status/recovery is signed by the unchanged host attestation key and may continue after mutation-token expiry.
- `DISABLED`/`REVOKED` hosts cannot create or advance rotation; revoke invalidates outstanding trust rotations.
- Any **unexpired** issued/staged authority rotation makes Policy Manager mutation read-only for that host until activation/abort; expired rows are cryptographically dead, status remains read-only, and the next root/operator mutation transaction first marks stale rows aborted so TTL cannot create a permanent uniqueness/fleet lock.
- Authority activation and policy-apply start must be serialized by SQLite so neither can race an authorization signed by the wrong generation.
- Hub seed files are fixed-size regular non-symlink files. Canonical/next are Hub-readable `0640`; previous recovery seed is root-only `0600`; no private seed enters DB/audit/logs.
- Agent authority public-key files are regular non-symlink root-owned files; pending/active/previous writes are descriptor-safe, fsynced, and serialized by `policy_transaction_lock()`.
- No new public MCP tool, arbitrary shell path, browser trust-rotation action, or generic dual-trust policy path.
- Existing `.bak.*` and `.sentinel-edit-backups/` recovery material must remain untracked and unstaged.
- Current feature branch must not be deployed merely to advance this plan. `RELEASE_READY=NOT_VERIFIED` remains until later release gates.

## Review Focus

- **Apply/cutover race:** if policy apply and authority activation start concurrently, exactly one transaction wins; the loser fails closed before an ordinary authorization is accepted under the wrong authority.
- **Promotion crash between DB and seed-file normalization:** restart must select the DB canonical key by key id even if canonical bytes still reside in `policy-signing.next.seed`; old seed must not return to ordinary signing.
- **Local-first Agent crash:** if `policy-authority.pub` is already new while Hub is still staged/old, status must distinguish staged vs activated; staged+expired token permits safe local revert without incrementing generation, activated resumes finalization.
- **Stale review/confirmation across cutover:** a confirmation envelope signed by the old authority must fail after that host migrates; no-expansion review may continue only if fresh base attestation/digest checks still pass and final authorization uses the current host signer.
- **Mixed fleet + enrollment:** during campaign host A may use next while host B/new enrollment use canonical old; after campaign promotion every ordinary signer/new enrollment uses new and previous seed is recovery-only.

---

### Task 1: Strict shared authority-rotation protocol

**Files:**
- Modify: `shared/sentinel_bs_shared/trust_rotation.py`
- Modify: `tests/test_policy_crypto.py`

**Interfaces:**
- Consumes: existing `SignatureEnvelopeV1`, `sign_model()`, `verify_signed_model()`, canonical UUID/key-id/base64 helpers and 60-second signed-object window.
- Produces:
  - `AuthorityRotationRequestV1`
  - `AuthorityRotationAuthorizationV1`
  - `AuthorityRotationActivationV1`
  - `AuthorityRotationAbortV1`
  - `AuthorityRotationStatusProofV1`
  - `AuthorityRotationAcceptanceV1`
  - `encode_authority_rotation_token(rotation_id: str, secret: str) -> str`
  - `parse_authority_rotation_token(token: str) -> tuple[str, str]`
  - `authority_rotation_token_digest(token: str) -> str`

- [ ] **Step 1: Write strict RED protocol tests in `tests/test_policy_crypto.py`.**

Pin these exact models and fields:

```python
class AuthorityRotationRequestV1(_StrictRotationModel):
    version: Literal["authority-rotation-request-v1"]
    rotation_id: str
    host_id: str
    token_digest: str
    current_authority_key_id: str
    expected_generation: StrictInt
    target_generation: StrictInt
    issued_at: StrictInt
    expires_at: StrictInt

class AuthorityRotationAuthorizationV1(_StrictRotationModel):
    version: Literal["authority-rotation-authorization-v1"]
    rotation_id: str
    host_id: str
    old_authority_key_id: str
    new_authority_key_id: str
    new_authority_public_key_b64u: str
    expected_generation: StrictInt
    target_generation: StrictInt
    authorization_nonce_b64u: str
    issued_at: StrictInt
    expires_at: StrictInt

class AuthorityRotationActivationV1(_StrictRotationModel):
    version: Literal["authority-rotation-activation-v1"]
    rotation_id: str
    host_id: str
    new_authority_key_id: str
    target_generation: StrictInt
    authorization_nonce_b64u: str
    issued_at: StrictInt
    expires_at: StrictInt

class AuthorityRotationAbortV1(_StrictRotationModel):
    version: Literal["authority-rotation-abort-v1"]
    rotation_id: str
    host_id: str
    token_digest: str
    current_authority_key_id: str
    expected_generation: StrictInt
    target_generation: StrictInt
    issued_at: StrictInt
    expires_at: StrictInt

class AuthorityRotationStatusProofV1(_StrictRotationModel):
    version: Literal["authority-rotation-status-v1"]
    rotation_id: str
    host_id: str
    attestation_key_id: str
    target_generation: StrictInt
    client_nonce_b64u: str
    issued_at: StrictInt
    expires_at: StrictInt

class AuthorityRotationAcceptanceV1(_StrictRotationModel):
    version: Literal["authority-rotation-acceptance-v1"]
    rotation_id: str
    host_id: str
    authority_key_id: str
    authority_generation: StrictInt
    client_nonce_b64u: str
    config_digest: str
    issued_at: StrictInt
    expires_at: StrictInt
```

Tests must prove canonical UUIDs, canonical key ids, exact 32-byte unpadded base64url public keys/nonces, lowercase SHA-256 digest, `target_generation == expected_generation + 1` where both exist, `StrictInt` rejects bool, <=60s signed windows, `extra=forbid`, and duplicate/unknown JSON fields fail through `SignatureEnvelopeV1` verification.

Authority tokens are deliberately distinct from attestation tokens:

```text
aur1.<canonical-rotation-uuid>.<canonical-unpadded-base64url-secret>
```

`parse_rotation_token()` must continue to reject `aur1`, and `parse_authority_rotation_token()` must reject `atr1`; cross-kind token reuse is impossible.

- [ ] **Step 2: Run dual-runtime RED.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_policy_crypto.py -k 'authority_rotation' -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_policy_crypto.py -k 'authority_rotation' -q
```

Expected: FAIL only because authority models/token helpers are absent.

- [ ] **Step 3: Implement the minimal shared models/helpers.**

Reuse `_canonical_uuid`, `_digest`, `_key_id`, `_canonical_b64u`, `_validate_window`; do not create a second validation style. `AuthorityRotationAcceptanceV1.config_digest` uses the existing lowercase 64-hex validator.

```python
def encode_authority_rotation_token(rotation_id: str, secret: str) -> str:
    rid = _canonical_uuid(rotation_id)
    canonical_secret = _canonical_b64u(secret)
    return f"aur1.{rid}.{canonical_secret}"


def parse_authority_rotation_token(token: str) -> tuple[str, str]:
    parts = token.split(".") if isinstance(token, str) else []
    if len(parts) != 3 or parts[0] != "aur1":
        raise ValueError("invalid authority rotation token")
    rid = _canonical_uuid(parts[1])
    secret = _canonical_b64u(parts[2])
    if token != f"aur1.{rid}.{secret}":
        raise ValueError("authority rotation token must be canonical")
    return rid, secret


def authority_rotation_token_digest(token: str) -> str:
    parse_authority_rotation_token(token)
    return hashlib.sha256(token.encode("ascii")).hexdigest()
```

- [ ] **Step 4: Run GREEN on both runtimes and the full policy-crypto file.**

- [ ] **Step 5: Commit.**

```bash
git add shared/sentinel_bs_shared/trust_rotation.py tests/test_policy_crypto.py
git commit -m "feat(trust): define authority rotation protocol"
```

---

### Task 2: Durable Hub campaign state, bounded key store, and authority ledger

**Files:**
- Create: `hub/sentinel_bs_hub/authority_keys.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Modify: `tests/test_storage.py`
- Create: `tests/test_authority_keys.py`

**Interfaces:**
- Consumes: Task 1 authority key ids/token digest; existing `trust_rotation_tokens(kind='authority')`; existing `HostTrustBinding.authority_generation`; current Hub signing seed path.
- Produces:
  - `AuthorityCampaignState`
  - `PolicyAuthorityKeyring`
  - `PolicyAuthorityKeyStore`
  - `SQLiteStorage.ensure_authority_state(canonical_key_id: str) -> AuthorityCampaignState`
  - `SQLiteStorage.stage_authority_campaign(...) -> AuthorityCampaignState`
  - `SQLiteStorage.get_authority_campaign_state() -> AuthorityCampaignState | None`
  - `SQLiteStorage.create_authority_rotation(...) -> TrustRotationRecord`
  - `SQLiteStorage.get_authority_rotation(rotation_id: str) -> TrustRotationRecord | None`
  - `SQLiteStorage.stage_authority_rotation(...) -> TrustRotationRecord | None`
  - `SQLiteStorage.activate_authority_rotation(...) -> TrustRotationRecord | None`
  - `SQLiteStorage.abort_authority_rotation(...) -> TrustRotationRecord | None`
  - `SQLiteStorage.promote_authority_campaign(campaign_id: str, now: datetime) -> AuthorityCampaignState | None`
  - `SQLiteStorage.has_any_active_policy_apply() -> bool`
  - optional CAS parameter on `create_policy_apply(..., expected_authority_key_id: str | None = None)`

- [ ] **Step 1: Write storage RED tests for singleton campaign state and per-host authority rotation.**

Add `authority_campaign_state` with exactly one row:

```sql
CREATE TABLE IF NOT EXISTS authority_campaign_state (
    singleton_id INTEGER PRIMARY KEY CHECK(singleton_id = 1),
    canonical_key_id TEXT NOT NULL,
    canonical_generation INTEGER NOT NULL CHECK(canonical_generation >= 1),
    campaign_id TEXT,
    target_key_id TEXT,
    target_public_key BLOB,
    target_generation INTEGER,
    staged_at TEXT,
    CHECK (
      (campaign_id IS NULL AND target_key_id IS NULL AND target_public_key IS NULL AND target_generation IS NULL AND staged_at IS NULL)
      OR
      (campaign_id IS NOT NULL AND target_key_id IS NOT NULL AND target_public_key IS NOT NULL AND target_generation IS NOT NULL AND staged_at IS NOT NULL)
    )
);
```

Tests pin:
- first bootstrap succeeds only when all non-terminal trusted hosts reference the supplied canonical key id and a single positive generation; existing fleet backfill is generation 1;
- staged target generation is canonical+1 and exactly one campaign may be staged;
- before any new attestation/authority token insert, the same `BEGIN IMMEDIATE` transaction marks expired `issued|staged` rows `aborted` with `invalidated_at=now`; this also closes the existing 7C2a uniqueness edge without a background cleaner;
- authority host token issuance requires staged campaign, non-terminal trusted host still at canonical id/generation, and no active policy apply for that host;
- ledger row is `kind='authority'`, target key/public are copied from campaign, one **unexpired** active host/kind uniqueness remains effective because stale rows are transitioned before insert;
- stage exact retry returns same nonce/row before TTL; expired retry fails;
- activation CAS changes only `authority_key_id` + `authority_generation`, never attestation binding/credential, and refuses an active policy apply;
- abort works only before activation and exact retry is idempotent while TTL lives;
- revoke invalidation continues to abort both attestation and authority rows;
- promotion refuses if any non-terminal trusted host still references canonical old id/gen, any authority rotation is issued/staged, or any policy apply is active/uncertain/awaiting-owner state;
- promotion updates DB canonical id/generation to target and clears staged campaign fields in one transaction.

- [ ] **Step 2: Add the policy-apply/rotation race RED.**

`create_policy_apply(... expected_authority_key_id=...)` must execute under `BEGIN IMMEDIATE` and, when the optional key id is supplied, refuse if:

```sql
hosts.authority_key_id != :expected_authority_key_id
OR EXISTS (
  SELECT 1 FROM trust_rotation_tokens
  WHERE host_id=:host_id AND kind='authority'
    AND state IN ('issued','staged') AND invalidated_at IS NULL
    AND expires_at > :now
)
```

`activate_authority_rotation()` performs the symmetric active-apply check in its own `BEGIN IMMEDIATE`. A deterministic two-connection test must prove apply-first => rotation refuses and rotation-first => apply refuses; never both commit.

Existing direct storage callers that omit `expected_authority_key_id` retain their legacy test semantics.

- [ ] **Step 3: Write key-store RED tests.**

`PolicyAuthorityKeyStore` derives companion paths from the configured current seed:

```text
policy-signing.seed
policy-signing.next.seed
policy-signing.previous.seed
```

For a custom `.../signing.seed`, companions are `.../signing.next.seed` and `.../signing.previous.seed`.

The store validates candidates descriptor-safely: regular/no-symlink, exact 32 bytes, owner equal to canonical seed owner, next/current group equal to canonical seed group, current/next mode `0640`; previous mode `0600`. It derives Ed25519 key ids from bytes.

`load(storage)` behavior:
- idle DB state: return only DB canonical signer; locate it in current first, then next only for DB-promoted/file-normalization crash recovery; never return old/noncanonical signer;
- staged campaign: return exactly canonical + target signers and require exact target id/public/generation match;
- `policy-signing.previous.seed` may exist from the immediately preceding promoted campaign, is validated as `0600`, but is never inserted into `signers`; staging a further campaign is refused until that previous recovery seed has been explicitly retired, so the bounded recovery slot is never overwritten;
- any signer outside canonical+staged, malformed/symlink/wrong mode/wrong owner/group, duplicate mismatched bytes or missing required target fails closed.

Expose:

```python
@dataclass(frozen=True, slots=True)
class PolicyAuthorityKeyring:
    canonical_key_id: str
    canonical_generation: int
    staged_key_id: str | None
    staged_generation: int | None
    signers: Mapping[str, Ed25519PrivateKey]

    def signer_for(self, key_id: str) -> Ed25519PrivateKey: ...
    def canonical_public_binding(self) -> tuple[bytes, str]: ...
```

`signer_for()` raises a fixed key-unavailable error for ids outside the bounded map.

- [ ] **Step 4: Implement crash-safe seed file lifecycle.**

`PolicyAuthorityKeyStore.stage_next_seed(seed: bytes)` atomically creates-or-matches next `0640` with current owner/group and fsyncs file+directory.

`finalize_promoted_files(canonical_key_id: str)` is idempotent:
1. verify DB canonical key id can be loaded from current or next;
2. if current is old, atomically create/match previous `0600` from old bytes without deleting current;
3. atomically replace current with canonical target bytes using temp+fsync+rename, preserving `0640` and owner/group;
4. fsync directory;
5. remove next only after current rereads to exact canonical id.

There is never a moment when `policy-signing.seed` is absent. If DB promotion committed but file normalization did not, keyring load still selects target from next and ordinary signing cannot select old.

`retire_previous(storage: SQLiteStorage, expected_previous_key_id: str)` refuses if a campaign is staged, any host references the previous id, or current canonical validation fails; then descriptor-safely unlinks only the exact previous seed and fsyncs the directory.

- [ ] **Step 5: Run focused storage/key-store GREEN x2.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_storage.py tests/test_authority_keys.py -k 'authority_campaign or authority_rotation or authority_key' -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_storage.py tests/test_authority_keys.py -k 'authority_campaign or authority_rotation or authority_key' -q
```

- [ ] **Step 6: Commit.**

```bash
git add hub/sentinel_bs_hub/authority_keys.py hub/sentinel_bs_hub/storage.py tests/test_storage.py tests/test_authority_keys.py
git commit -m "feat(trust): add authority campaign state"
```

---

### Task 3: Per-host signer selection and mutation fencing in Policy Manager

**Files:**
- Modify: `hub/sentinel_bs_hub/policy_control.py`
- Modify: `tests/test_policy_control_service.py`
- Modify: `tests/test_policy_apply_integration.py`

**Interfaces:**
- Consumes: Task 2 `PolicyAuthorityKeyring` provider and storage apply/rotation CAS fence.
- Produces: `PolicyControlService` that selects signer by each host's persisted `authority_key_id` while retaining backward-compatible single-key construction for existing tests/callers.

- [ ] **Step 1: Write RED mixed-fleet signer tests.**

Keep the existing constructor usable:

```python
PolicyControlService(storage, sessions, authority_private_key, audit=...)
```

Add a provider form:

```python
PolicyControlService(
    storage,
    sessions,
    authority_private_key=None,
    authority_keyring_provider=lambda: key_store.load(storage),
    audit=...,
)
```

Reject both/neither authority sources.

Tests create host A persisted with old id/gen1 and host B with next id/gen2 while campaign is staged. Verify `attest()`, confirmation creation, apply authorization and rollback authorization use A=old signer and B=next signer. A key id not in the bounded keyring raises `PolicyControlUnavailable("policy trust unavailable")`.

- [ ] **Step 2: Pin stale confirmation behavior across cutover.**

Create an expansion review for host A under old signer, rotate A persisted trust to next, then apply with the old confirmation token. `_verify_confirmation()` must select the host's current signer and reject the old envelope. A new review/confirmation under next succeeds.

No-expansion review does not carry a confirmation envelope; its later apply still re-attests current base state and signs the final authorization with the current host signer.

- [ ] **Step 3: Implement one signer-selection helper and replace every global signing site.**

Use:

```python
def _authority_for_host(self, host_id: str) -> tuple[Ed25519PrivateKey, str]:
    trust = self.storage.get_host_trust(host_id)
    if trust is None:
        raise PolicyControlUnavailable("policy trust unavailable")
    ring = self._authority_keyring()
    try:
        signer = ring.signer_for(trust.authority_key_id)
    except AuthorityKeyUnavailable as exc:
        raise PolicyControlUnavailable("policy trust unavailable") from exc
    return signer, trust.authority_key_id
```

Apply it to:
- `attest()` availability fence;
- `review()` confirmation signing;
- `review_config()` confirmation signing;
- `_verify_confirmation()` current-authority verification;
- `apply()` V1/V2 authorization signing;
- rollback review/authorization signing and any persisted/audit authority id field.

No method may use `self.authority_private_key`/`self.authority_key_id` as an implicit global signer after provider mode is enabled.

- [ ] **Step 4: Wire apply-start CAS.**

Before ordinary authorization is dispatched, `apply()` passes its selected `authority_key_id` to storage `create_policy_apply(... expected_authority_key_id=...)`. If a rotation is issued/staged or the host authority changed, return a fail-closed conflict/unavailable outcome without dispatching to Agent.

- [ ] **Step 5: Run dual-runtime focused and existing Policy Manager regression.**

- [ ] **Step 6: Commit.**

```bash
git add hub/sentinel_bs_hub/policy_control.py tests/test_policy_control_service.py tests/test_policy_apply_integration.py
git commit -m "feat(policy): select authority signer per host"
```

---

### Task 4: Hub campaign service, dynamic enrollment authority, HTTP and root CLI

**Files:**
- Create: `hub/sentinel_bs_hub/authority_rotation.py`
- Modify: `hub/sentinel_bs_hub/enrollment.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `hub/sentinel_bs_hub/audit.py`
- Modify: `tests/test_enrollment.py`
- Modify: `tests/test_hub_cli.py`
- Modify: `tests/test_panel_lifecycle.py` only for audit filter coverage if that file owns the existing allowlist assertion.

**Interfaces:**
- Consumes: Tasks 1-3 models, campaign storage, key store/provider, per-host policy signer.
- Produces:
  - `AuthorityRotationService`
  - dynamic canonical authority provider for `EnrollmentService`
  - HTTP `/api/trust/authority/stage|activate|abort|status|accept`
  - root CLI `authority-campaign stage|promote|retire-previous`
  - root CLI `token authority-rotate --host-id ... --ttl ...`

- [ ] **Step 1: RED dynamic enrollment canonical-authority test.**

Extend `EnrollmentService` without breaking static callers:

```python
EnrollmentService(
    storage,
    authority_public_key: bytes | None = None,
    *,
    authority_provider: Callable[[], tuple[bytes, str] | None] | None = None,
)
```

Exactly one source may be configured. Implement one private `_authority_binding()` call that returns `(public_bytes, key_id)` atomically from a single provider snapshot; every enrollment/trust-migration operation calls it once and does not fetch public/id separately. Public properties may delegate to it for compatibility. During staged campaign new enrollment still receives old canonical; immediately after DB campaign promotion it receives new canonical even before seed filenames are normalized.

- [ ] **Step 2: RED Hub per-host stage/activate/status/abort service tests.**

`AuthorityRotationService.create_token(host_id, ttl_seconds=600)` requires a staged campaign and delegates durable issuance to storage. It returns an `aur1` token.

`stage(token, request_envelope)`:
1. parse token, get exact authority row/campaign/current host trust;
2. verify `AuthorityRotationRequestV1` with the host's current attestation public key;
3. require token digest, old authority id/generation and target generation exact;
4. generate/reuse one 32-byte authorization nonce and storage-stage the row;
5. sign `AuthorityRotationAuthorizationV1` using the host's CURRENT authority signer, embedding campaign target public/id/gen and exact nonce;
6. exact retry before token TTL returns the same logical authorization values; it does not create a second row/generation.

`activate(token, envelope)` verifies `AuthorityRotationActivationV1` with unchanged host attestation, exact target/nonce/generation and calls storage CAS. Expired token fails even for exact activated retry.

`abort(token, envelope)` verifies host-attestation-signed `AuthorityRotationAbortV1`; only issued/staged can abort.

`status(rotation_id, envelope)` verifies `AuthorityRotationStatusProofV1` with current stored host attestation and returns state/generations/key ids plus the immutable rotation `expires_at` without requiring mutation token and without mutating state. `expires_at` lets Agent distinguish a still-live staged mutation from a cryptographically dead staged row without turning status into cleanup.

- [ ] **Step 3: RED acceptance endpoint test.**

`accept(rotation_id, envelope)` is read-only and only valid after activated state. It:
1. verifies host-attestation-signed status proof;
2. calls `PolicyControlService.attest(host_id)` to obtain a fresh live root-attested config state using the host's newly persisted signer selection;
3. signs `AuthorityRotationAcceptanceV1` with the target/new authority signer, binding rotation, host, target authority generation, caller client nonce and the fresh `config_digest`;
4. returns the signed envelope with `Cache-Control: no-store`.

No credential, token or browser owner session can substitute for host attestation proof.

- [ ] **Step 4: Add FastAPI endpoints and redacted audit.**

Use strict request/response models and fixed `401 invalid authority rotation` failures. Mutation endpoints carry `Cache-Control: no-store`. Status/accept are read-only and do not generate audit noise. On state transitions only, append:

```text
trust_rotate_authority_stage
trust_rotate_authority_activate
trust_rotate_abort
```

Allowed audit args: `rotation_id`, expected/target generation, old/new key ids. Never token, signature, public/private key bytes, nonce, credential or security-file path/content.

Add allowlist support for `trust_rotate_authority_stage`, `trust_rotate_authority_activate`, `trust_rotate_authority_promote` and existing `trust_rotate_abort`.

- [ ] **Step 5: Add root campaign CLI RED tests.**

Commands:

```text
sentinel-bs-hub authority-campaign stage --db DB --signing-key-file FILE
sentinel-bs-hub token authority-rotate --db DB --signing-key-file FILE --host-id UUID --ttl 600
sentinel-bs-hub authority-campaign promote --db DB --signing-key-file FILE
sentinel-bs-hub authority-campaign retire-previous --db DB --signing-key-file FILE --previous-key-id ed25519-sha256:<64hex>
```

`stage`:
- requires effective root when operating on production-owned files;
- refuses to start a new campaign while `*.previous.seed` exists; previous recovery material must be explicitly retired first, so a later campaign cannot overwrite the only recovery slot;
- atomically creates-or-matches `*.next.seed` first, then stages DB campaign using its derived public/id; rerun after file-before-DB crash adopts the exact existing next seed;
- if DB campaign already staged, exact same next id is idempotent; different next file fails closed;
- prints only campaign id, current/target key ids and generations; never seed.

`promote`:
- calls DB promotion gate first;
- appends redacted `trust_rotate_authority_promote` audit;
- then calls idempotent file normalization. If file normalization fails after DB commit, command exits nonzero but durable DB canonical remains target and runtime key loader still selects target from next. Rerun completes normalization.

`retire-previous` requires literal expected previous key id and storage proof that no campaign is staged and no host references that id. It never runs automatically from promotion.

- [ ] **Step 6: Wire app dynamically.**

When a valid current signing seed exists, app creates one `PolicyAuthorityKeyStore`. It initializes/loads DB canonical state, passes `lambda: key_store.load(storage)` to `PolicyControlService`, passes `key_store.load(storage).canonical_public_binding` through an enrollment provider, and constructs `AuthorityRotationService` from the same source. Policy Manager OFF may still expose root-attestation trust-rotation HTTP service if the signing seed is valid; browser Policy Manager remains OFF.

- [ ] **Step 7: Dual-runtime focused GREEN and commit.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_policy_control_service.py -k 'authority_rotation or authority_campaign or dynamic_authority' -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_policy_control_service.py -k 'authority_rotation or authority_campaign or dynamic_authority' -q
```

Commit:

```bash
git add hub/sentinel_bs_hub/authority_rotation.py hub/sentinel_bs_hub/enrollment.py hub/sentinel_bs_hub/app.py hub/sentinel_bs_hub/main.py hub/sentinel_bs_hub/audit.py tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py
git commit -m "feat(trust): add authority rotation hub flow"
```

---

### Task 5: Root-safe Agent authority-pin lifecycle and CLI

**Files:**
- Modify: `agent/sentinel_bs_agent/policy_trust.py`
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Modify: `agent/sentinel_bs_agent/main.py`
- Modify: `tests/test_policy_trust.py`
- Modify: `tests/test_agent_cli.py`

**Interfaces:**
- Consumes: Task 1 signed models; Task 4 HTTP contracts.
- Produces:
  - `PendingAuthorityRotation`
  - descriptor-safe prepare/promote/revert/finalize/clear helpers
  - runtime `stage_authority_rotation_once`, `activate_authority_rotation_once`, `abort_authority_rotation_once`, `authority_rotation_status_once`, `authority_rotation_accept_once`
  - root CLI `trust-rotate-authority --token-stdin`
  - root CLI `trust-rotate-authority-abort --token-stdin`

- [ ] **Step 1: RED root filesystem contract.**

Files:

```text
policy-authority.pub           active public key, 0644
policy-authority.next.pub      pending target public key, 0644
authority-rotation.json        pending receipt, 0600
policy-authority.previous.pub  exact recovery-only old public key, 0644
trust-generations.json         existing generation metadata
```

`PendingAuthorityRotation` contains only non-secret control material:

```python
@dataclass(frozen=True, slots=True)
class PendingAuthorityRotation:
    rotation_id: str
    host_id: str
    token_digest: str
    old_key_id: str
    new_key_id: str
    expected_generation: int
    target_generation: int
    authorization_nonce_b64u: str
```

Tests pin regular/no-symlink owner/mode/size, exact create-or-match retry, file+directory fsync, receipt bounds, generation consistency, and no token/signature/credential/private key persisted.

- [ ] **Step 2: RED local-first cutover/crash states.**

`prepare_pending_authority_rotation()` verifies the Hub authorization with CURRENT `policy-authority.pub`, verifies exact request/token/host/generations and target public->key-id derivation, then durably writes next+receipt under `policy_transaction_lock`.

`promote_pending_authority_rotation()` first creates/matches previous from current, then atomically replaces current with next. **It does not update `authority_generation` yet.** The local generation remains expected until Hub activation is cryptographically confirmed, so pre-activation abort/revert never decrements a committed generation.

Phase detector must recognize:

```text
prepared:          active=old, next=new, no previous
promotion_started: active=old, next=new, previous=old
local_new:         active=new, previous=old, receipt present (next may exist or be cleaned)
activated_local:   active=new, authority_generation=target, previous+receipt retained pending acceptance
```

Every partial rename/write crash must resume deterministically; symlink replacement between network calls and local finalize must fail closed.

- [ ] **Step 3: RED safe pre-activation revert.**

`revert_uncommitted_authority_rotation()` is callable only after a signed-status HTTP response proves Hub state is `issued|staged`, not `activated`. It restores exact previous old public key atomically, leaves generation at expected, then clears next/previous/receipt. It never acts from a generic network/401 failure.

- [ ] **Step 4: Implement runtime HTTPS clients and root orchestrator.**

Every client requires verified HTTPS before network I/O and parses strict fixed responses.

`rotate_root_authority()` flow:
1. require root, HTTPS, nonblank valid `aur1` token;
2. load active trust + local expected authority generation;
3. sign `AuthorityRotationRequestV1` with unchanged host attestation key and call stage;
4. verify returned `AuthorityRotationAuthorizationV1` with CURRENT pinned authority, then persist pending next+receipt;
5. local-promote authority public pin, retaining previous, generation still expected;
6. sign activation with host attestation and call activate;
7. on lost/ambiguous activation response, call signed status with host attestation;
8. `activated` => set local authority generation to target atomically; `issued|staged` while mutation token still valid => retry activation; expired/denied mutation plus signed status still pre-activated => safe local revert and report aborted/uncommitted; unknown mismatch => fail closed preserving recovery material;
9. call acceptance endpoint using a fresh client nonce/status proof; verify returned `AuthorityRotationAcceptanceV1` with active NEW authority public key and exact target generation/config digest shape;
10. only after acceptance clear previous+receipt/next.

`abort_root_authority()`:
- if Hub confirms abort before activation, revert local pin if already new and cleanup;
- if Hub reports activated, refuse rollback and resume activated finalization path;
- generic failure preserves all local recovery material.

- [ ] **Step 5: Add CLI commands and prove Agent credential is untouched.**

CLI:

```text
sentinel-bs-agent trust-rotate-authority --hub-url https://... --token-stdin --policy-trust-dir /etc/sentinel-bs
sentinel-bs-agent trust-rotate-authority-abort --hub-url https://... --token-stdin --policy-trust-dir /etc/sentinel-bs
```

Tests assert identity/credential file bytes are unchanged through success, retry, abort and crash recovery. No `systemctl` restart is required for pin rotation itself; root helper reads canonical trust on each policy transaction.

- [ ] **Step 6: Run focused GREEN x2 and commit.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py -k 'authority_rotation' -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py -k 'authority_rotation' -q
```

Commit:

```bash
git add agent/sentinel_bs_agent/policy_trust.py agent/sentinel_bs_agent/runtime.py agent/sentinel_bs_agent/main.py tests/test_policy_trust.py tests/test_agent_cli.py
git commit -m "feat(trust): rotate agent authority pin safely"
```

---

### Task 6: Mixed-fleet campaign acceptance, installer preservation, restart/promotion/retirement gates

**Files:**
- Modify: `tests/test_m5b_policy_manager_integration.py`
- Modify: `tests/test_policy_apply_integration.py`
- Modify: `tests/test_installer_layout.py`
- Modify: `tests/test_mcp_server.py`
- Modify after source acceptance: `docs/HANDOFF.md`
- Modify after source acceptance: `docs/superpowers/plans/2026-09-19-m7-product-finish-line.md`

**Interfaces:** No new production interface. This task proves the complete 7C2b campaign and release-state contract.

- [ ] **Step 1: Add mixed-fleet end-to-end acceptance.**

One deterministic integration scenario must prove:

```text
campaign canonical old/gen1 + staged next/gen2
host A old/gen1, host B old/gen1
-> rotate A local+Hub to next/gen2
-> ordinary policy A signed only by next; old authorization rejected
-> ordinary policy B still signed only by old
-> new enrollment still pins old canonical during campaign
-> campaign promotion refuses because B still old
-> rotate B to next/gen2
-> no outstanding authority rotation, no active apply
-> promote campaign
-> new enrollment immediately pins next canonical
-> key-store reload/restart exposes only next for ordinary signing
-> previous old seed remains recovery-only and cannot sign A/B policy
```

- [ ] **Step 2: Add promotion-fence scenarios.**

Promotion must refuse independently for:
- one non-terminal trusted host still old;
- any issued/staged authority rotation;
- policy apply `applying`;
- `unknown` reconciliation state;
- `applied_after_unknown_awaiting_owner_ack`;
- `conflict_after_unknown_awaiting_owner_resolution`.

Terminal revoked hosts do not block fleet completion and their outstanding rotations are already invalidated.

- [ ] **Step 3: Add crash/restart acceptance.**

Prove:
- staged campaign restart loads exactly two ids current+next and exact generations;
- DB promotion followed by simulated failure before current-seed replacement restarts with **only new canonical signer for ordinary operations**, loaded from next by key id;
- rerun file normalization produces current=new, previous=old, next absent;
- previous retirement refuses wrong expected id, active references, staged campaign, malformed current; exact valid retirement deletes only previous.

- [ ] **Step 4: Extend installer preservation tests.**

Agent upgrade byte-for-byte preservation set must include when present:

```text
policy-authority.pub
policy-authority.next.pub
policy-authority.previous.pub
authority-rotation.json
trust-generations.json
attestation.key
attestation.next.key
attestation.previous.key
attestation-rotation.json
```

Hub upgrade preservation set must include:

```text
policy-signing.seed
policy-signing.next.seed
policy-signing.previous.seed
hub.env
panel-owner-subjects.json
panel-csrf.secret
```

Upgrade must never generate, normalize, discard or overwrite campaign/rotation material.

- [ ] **Step 5: Pin unchanged MCP surface.**

`tests/test_mcp_server.py` remains exact length `10`; no `authority`, `trust`, `rotation`, or campaign MCP tool is added.

- [ ] **Step 6: Run focused 7C2b gate x2.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_authority_keys.py tests/test_storage.py tests/test_enrollment.py tests/test_policy_control_service.py tests/test_policy_trust.py tests/test_agent_cli.py tests/test_hub_cli.py tests/test_m5b_policy_manager_integration.py tests/test_policy_apply_integration.py tests/test_installer_layout.py tests/test_mcp_server.py -k 'authority_rotation or authority_campaign or authority_keyring or generation_two or exact_stable_toolset' -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_authority_keys.py tests/test_storage.py tests/test_enrollment.py tests/test_policy_control_service.py tests/test_policy_trust.py tests/test_agent_cli.py tests/test_hub_cli.py tests/test_m5b_policy_manager_integration.py tests/test_policy_apply_integration.py tests/test_installer_layout.py tests/test_mcp_server.py -k 'authority_rotation or authority_campaign or authority_keyring or generation_two or exact_stable_toolset' -q
```

- [ ] **Step 7: Run affected regression x2.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_policy_trust.py tests/test_policy_apply_root.py tests/test_policy_apply_integration.py tests/test_policy_control_service.py tests/test_m5b_policy_manager_integration.py tests/test_storage.py tests/test_enrollment.py tests/test_host_lifecycle.py tests/test_agent_cli.py tests/test_agent_runtime.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_authenticated_agent_ws.py tests/test_installer_layout.py -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_policy_trust.py tests/test_policy_apply_root.py tests/test_policy_apply_integration.py tests/test_policy_control_service.py tests/test_m5b_policy_manager_integration.py tests/test_storage.py tests/test_enrollment.py tests/test_host_lifecycle.py tests/test_agent_cli.py tests/test_agent_runtime.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_authenticated_agent_ws.py tests/test_installer_layout.py -q
```

- [ ] **Step 8: Full source/hygiene gate x2.**

```bash
sudo env PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests -q
sudo env PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests -q
sudo .venv/bin/pip check
sudo .venv313/bin/pip check
sudo env PYTHONPYCACHEPREFIX=/tmp/sentinel-bs-pyc312 .venv/bin/python -m compileall -q agent hub shared tools
sudo env PYTHONPYCACHEPREFIX=/tmp/sentinel-bs-pyc313 .venv313/bin/python -m compileall -q agent hub shared tools
sudo systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket
git diff --check
git diff --cached --check
```

- [ ] **Step 9: Security self-review before source push.**

Read the exact branch diff and verify:
- no Agent credential or panel/MCP auth can create/advance authority rotation;
- keyring is max two signers only while campaign staged and previous is never ordinary signer;
- apply-start and activation race is transactionally fenced;
- stale old confirmation cannot survive host cutover;
- mutation retry TTL is checked before idempotent return;
- status/accept are read-only;
- local generation is not advanced until Hub activation is confirmed;
- campaign promotion requires all non-terminal trusted hosts target-aligned, no outstanding authority rotations and no active/uncertain apply;
- DB-promoted/file-not-normalized crash loads only new canonical ordinary signer;
- no token/seed/signature/credential/security-file content is in audit/logs;
- `.bak.*` and `.sentinel-edit-backups/` remain untracked/unstaged.

Any BLOCKER/IMPORTANT becomes a failing regression test before a fix.

- [ ] **Step 10: Final source commit/push and control-plane sync.**

Stage only intentional source/tests, commit final acceptance as:

```bash
git commit -m "feat(trust): complete authority rotation campaign"
git push origin HEAD:feature/m5b-policy-manager
```

Verify exact remote SHA independently through GitHub. Then update `docs/HANDOFF.md`, M7 finish-line plan, Draft PR #1 and Asana M7.7 with exact evidence. Keep `RELEASE_READY=NOT_VERIFIED`, Policy Manager production mode OFF and current feature source undeployed.
