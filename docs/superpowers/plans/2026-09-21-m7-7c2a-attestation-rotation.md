# M7 7C2a Host Attestation Rotation Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Add root-only, staged, crash-recoverable rotation of an existing host's Ed25519 attestation key without changing `host_id`, Agent credential, or Hub policy-authority trust.

**Architecture:** Reuse the existing root trust directory, `policy_transaction_lock()`, Ed25519 signing helpers, verified HTTPS enrollment service, SQLite `BEGIN IMMEDIATE` CAS style, terminal-host fences and audit log. Rotation is two-phase: the current attestation key authorizes staging of a new key, then possession of the new key authorizes activation. Durable generations and a bounded rotation ledger make retries idempotent and prevent replay/downgrade. Ordinary policy attest/apply always accepts only the active attestation binding.

**Tech Stack:** Python 3.12/3.13, FastAPI/Pydantic v2, cryptography Ed25519, SQLite WAL, pytest/pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-09-21-m7-trust-rotation-design.md`

## Global Constraints

- Agent credential alone MUST NOT mint, stage, activate, abort, recover, or replace attestation trust.
- Existing non-null trust bindings migrate to `attestation_generation=1`; unbound hosts remain generation `0`.
- Every successful activation advances exactly `expected_generation + 1`; generation never decrements.
- `DISABLED` and `REVOKED` hosts fail closed and revocation invalidates outstanding attestation-rotation state.
- Mutation tokens expire within `1..600` seconds; exact mutation retries also stop after token expiry.
- Read-only crash-recovery status uses a signed proof from a key already bound to the exact rotation record; no live mutation token is required.
- Private seeds, plaintext tokens, signatures, credentials and security-file contents never enter audit/log payloads.
- Root trust writes remain descriptor-safe, non-symlink, owner/mode checked, fsynced and serialized by `policy_transaction_lock()`.
- No public MCP tool is added; public MCP remains exactly 10 tools.
- Production remains untouched during this source slice.

## Review Focus

1. **Lost activation response:** Hub may have committed the new public key while Agent still has `attestation.next.key`; status proof must let root discover `activated` and finish local promotion.
2. **Expired consumed retry:** a staged/activated mutation request repeated after token expiry must fail; exact retry semantics never outlive TTL.
3. **Old-key replay:** after generation N+1 activates, any stage/activation signed for N or by the retired key must fail without changing current binding.
4. **Filesystem race/symlink:** pending-key/receipt creation or promotion must fail closed on wrong owner, mode, type or symlink and never overwrite the active key with unverified material.
5. **Terminal transition mid-rotation:** revoke/disable before activation must invalidate pending Hub state; later activation/status cannot resurrect trust or change terminal host binding.

---

### Task 1: Strict signed rotation models and token format

**Files:**
- Create: `shared/sentinel_bs_shared/trust_rotation.py`
- Modify: `tests/test_policy_crypto.py`

**Interfaces:**
- Produces: `AttestationRotationStageV1`, `AttestationRotationActivationV1`, `AttestationRotationAbortV1`, `AttestationRotationStatusProofV1`, `encode_rotation_token(rotation_id: str, secret: str) -> str`, `parse_rotation_token(token: str) -> tuple[str, str]`, `rotation_token_digest(token: str) -> str`.
- Reuses: `SignatureEnvelopeV1`, `sign_model()`, `verify_signed_model()`, `key_id_for_public_key()` from `policy_crypto.py`.

- [ ] **Step 1: Write failing strict-model tests**

Add tests that construct valid objects and reject non-canonical UUIDs, malformed key IDs/digests/nonces, boolean generations, `target_generation != expected_generation + 1`, expired/over-60s signed objects, duplicate/extra fields, malformed combined tokens and non-canonical round trips.

Representative contract:

```python
class AttestationRotationStageV1(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)
    version: Literal["attestation-rotation-stage-v1"] = "attestation-rotation-stage-v1"
    rotation_id: str
    host_id: str
    token_digest: str
    current_attestation_key_id: str
    new_attestation_key_id: str
    new_attestation_public_key_b64u: str
    expected_generation: StrictInt = Field(ge=1)
    target_generation: StrictInt = Field(ge=2)
    issued_at: StrictInt = Field(gt=0)
    expires_at: StrictInt = Field(gt=0)
```

Activation/status objects use the same exact `rotation_id`, `host_id`, target key/generation plus a 32-byte unpadded base64url nonce.

- [ ] **Step 2: Run RED on both runtimes**

```bash
PYTHONDONTWRITEBYTECODE=1 .venv/bin/python -B -m pytest tests/test_policy_crypto.py -k 'attestation_rotation' -q
PYTHONDONTWRITEBYTECODE=1 .venv313/bin/python -B -m pytest tests/test_policy_crypto.py -k 'attestation_rotation' -q
```

Expected: FAIL because `sentinel_bs_shared.trust_rotation` does not exist.

- [ ] **Step 3: Implement the minimal shared module**

Use local validators matching the existing canonical UUID, lowercase SHA-256, Ed25519 key-id and unpadded base64url contracts. Combined mutation token format is:

```text
atr1.<canonical-rotation-uuid>.<urlsafe-random-secret>
```

`parse_rotation_token()` validates the prefix, canonical UUID and non-empty unpadded base64url secret. `rotation_token_digest()` is SHA-256 hex over the full token bytes.

- [ ] **Step 4: Run GREEN on both runtimes**

Run the same commands; expected PASS.

- [ ] **Step 5: Commit**

```bash
git add shared/sentinel_bs_shared/trust_rotation.py tests/test_policy_crypto.py
git commit -m "feat(trust): define attestation rotation protocol"
```

---

### Task 2: Durable generations and Hub rotation ledger

**Files:**
- Modify: `hub/sentinel_bs_hub/storage.py`
- Modify: `tests/test_storage.py`

**Interfaces:**
- Extend `HostTrustBinding` with `attestation_generation: int` and `authority_generation: int`.
- Produce storage methods:
  - `create_attestation_rotation(rotation_id, token_hash, host_id, expires_at) -> HostTrustBinding`
  - `stage_attestation_rotation(...) -> AttestationRotationRecord | None`
  - `activate_attestation_rotation(...) -> AttestationRotationRecord | None`
  - `get_attestation_rotation(rotation_id: str) -> AttestationRotationRecord | None`
  - `invalidate_host_trust_rotations(host_id: str, at: datetime) -> None`

- [ ] **Step 1: Write migration/CAS/replay tests first**

Tests must prove:

```python
assert storage.get_host_trust(host_id).attestation_generation == 1
assert storage.get_host_trust(host_id).authority_generation == 1
```

for existing bound rows after `initialize()`, and generation `0` for unbound rows.

Create `trust_rotation_tokens` with exact fields:

```sql
rotation_id TEXT PRIMARY KEY,
token_hash TEXT UNIQUE NOT NULL,
host_id TEXT NOT NULL REFERENCES hosts(host_id) ON DELETE CASCADE,
kind TEXT NOT NULL CHECK(kind IN ('attestation','authority')),
expected_generation INTEGER NOT NULL,
target_generation INTEGER NOT NULL,
expected_key_id TEXT NOT NULL,
target_key_id TEXT,
target_public_key BLOB,
activation_nonce BLOB,
expires_at TEXT NOT NULL,
state TEXT NOT NULL CHECK(state IN ('issued','staged','activated','aborted')),
staged_at TEXT,
activated_at TEXT,
invalidated_at TEXT
```

Pin `BEGIN IMMEDIATE` behavior: only `issued -> staged -> activated`; exact same stage/activate retry returns the committed record while unexpired; mismatched key/generation/data returns `None`; expired retry returns `None`.

- [ ] **Step 2: Run storage RED x2**

```bash
.venv/bin/python -B -m pytest tests/test_storage.py -k 'trust_generation or attestation_rotation' -q
.venv313/bin/python -B -m pytest tests/test_storage.py -k 'trust_generation or attestation_rotation' -q
```

- [ ] **Step 3: Implement schema migration and atomic methods**

Add host columns:

```sql
attestation_generation INTEGER NOT NULL DEFAULT 0,
authority_generation INTEGER NOT NULL DEFAULT 0
```

Backfill only rows with complete existing trust to generation `1`; partial trust remains an error. Stage captures `target_public_key`, `target_key_id` and random 32-byte `activation_nonce`. Activation updates `hosts.attestation_public_key`, `hosts.attestation_key_id`, `hosts.attestation_generation` and rotation state in one transaction.

Revoke extends its existing transaction to set `invalidated_at` and `state='aborted'` for outstanding trust rotations.

- [ ] **Step 4: Run GREEN x2 plus existing trust/storage bundle**

```bash
.venv/bin/python -B -m pytest tests/test_storage.py tests/test_enrollment.py -q
.venv313/bin/python -B -m pytest tests/test_storage.py tests/test_enrollment.py -q
```

- [ ] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub/storage.py tests/test_storage.py
git commit -m "feat(trust): persist attestation rotation generations"
```

---

### Task 3: Hub service, HTTP API, root token CLI and audit

**Files:**
- Modify: `hub/sentinel_bs_hub/enrollment.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `tests/test_enrollment.py`
- Modify: `tests/test_hub_cli.py`
- Modify: `tests/test_panel_lifecycle.py`

**Interfaces:**
- `EnrollmentService.create_attestation_rotation_token(host_id: str, ttl_seconds: int = 600) -> str`
- `EnrollmentService.stage_attestation_rotation(token: str, envelope: SignatureEnvelopeV1) -> AttestationRotationRecord`
- `EnrollmentService.activate_attestation_rotation(token: str, envelope: SignatureEnvelopeV1) -> AttestationRotationRecord`
- `EnrollmentService.abort_attestation_rotation(token: str, envelope: SignatureEnvelopeV1) -> AttestationRotationRecord`
- `EnrollmentService.attestation_rotation_status(rotation_id: str, envelope: SignatureEnvelopeV1) -> AttestationRotationRecord`
- HTTP endpoints: `/api/trust/attestation/stage`, `/api/trust/attestation/activate`, `/api/trust/attestation/abort`, `/api/trust/attestation/status`.
- Hub CLI: `sentinel-bs-hub token attestation-rotate --host-id ... --ttl 600` prints only the combined opaque token.

- [ ] **Step 1: Write service/API/CLI RED tests**

Cover current-key stage signature verification, new-key activation verification, current-key abort verification before activation, token digest binding, token-host binding, generation CAS, TTL, exact retry, wrong old/new key, wrong activation nonce, terminal hosts and status proof after mutation-token expiry. Abort must allow only `issued`/`staged -> aborted`, never `activated -> aborted`; exact abort retry while unexpired is idempotent.

The stage algorithm must be pinned as:

```python
rotation_id, _ = parse_rotation_token(token)
record = storage.get_attestation_rotation(rotation_id)
current = storage.get_host_trust(record.host_id)
stage = verify_signed_model(
    Ed25519PublicKey.from_public_bytes(current.attestation_public_key),
    envelope,
    AttestationRotationStageV1,
)
assert stage.token_digest == rotation_token_digest(token)
assert stage.expected_generation == current.attestation_generation
assert stage.target_generation == current.attestation_generation + 1
```

Activation verifies `AttestationRotationActivationV1` using the staged target public key, never the old key or Agent credential.

Status verifies `AttestationRotationStatusProofV1` with the staged/new key recorded in that exact rotation and returns only `rotation_id`, `state`, generations and key IDs.

- [ ] **Step 2: Run RED x2**

```bash
.venv/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py -k 'attestation_rotation' -q
.venv313/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py -k 'attestation_rotation' -q
```

- [ ] **Step 3: Implement service/API/CLI minimally**

FastAPI request bodies carry `token` + `SignatureEnvelopeV1` for stage/activate/abort; status carries `rotation_id` + signed status proof and no mutation token. Abort proof is signed by the CURRENT active attestation key and is accepted only before activation. All failures return fixed 401/409-style details without leaking which proof component failed.

Append redacted audit events only after successful state transitions:

```python
args_summary={
    "rotation_id": record.rotation_id,
    "expected_generation": record.expected_generation,
    "target_generation": record.target_generation,
    "old_key_id": record.expected_key_id,
    "new_key_id": record.target_key_id,
}
```

Never include token/signature/public/private key bytes.

Add the three mutation operation names to `_ALLOWED_AUDIT_OPERATIONS`: `trust_rotate_attestation_stage`, `trust_rotate_attestation_activate`, `trust_rotate_abort`; status is read-only and need not create audit noise.

- [ ] **Step 4: GREEN x2 plus terminal lifecycle tests**

```bash
.venv/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_host_lifecycle.py -q
.venv313/bin/python -B -m pytest tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_host_lifecycle.py -q
```

- [ ] **Step 5: Commit**

```bash
git add hub/sentinel_bs_hub/enrollment.py hub/sentinel_bs_hub/app.py hub/sentinel_bs_hub/main.py hub/sentinel_bs_hub/panel/routes.py tests/test_enrollment.py tests/test_hub_cli.py tests/test_panel_lifecycle.py
git commit -m "feat(trust): stage and activate attestation rotation"
```

---

### Task 4: Root-safe pending key lifecycle and Agent rotation CLI

**Files:**
- Modify: `agent/sentinel_bs_agent/policy_trust.py`
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Modify: `agent/sentinel_bs_agent/main.py`
- Modify: `tests/test_policy_trust.py`
- Modify: `tests/test_agent_cli.py`

**Interfaces:**
- `PendingAttestationRotation` dataclass with rotation id, host id, old/new key ids, expected/target generation.
- `prepare_pending_attestation_rotation(...) -> tuple[PendingAttestationRotation, bytes]`
- `load_pending_attestation_rotation(...) -> PendingAttestationRotation | None`
- `promote_pending_attestation_rotation(...) -> RootTrustMaterial`
- `clear_completed_attestation_rotation(...) -> None`
- Runtime functions `stage_attestation_rotation_once()`, `activate_attestation_rotation_once()`, `abort_attestation_rotation_once()`, `attestation_rotation_status_once()`.
- Root orchestration `rotate_root_attestation(...) -> RootTrustMaterial`.
- CLI commands: `sentinel-bs-agent trust-rotate-attestation --hub-http-url ... --policy-trust-dir /etc/sentinel-bs --token-stdin` and root-only `sentinel-bs-agent trust-rotate-attestation-abort ... --token-stdin` for an existing pre-activation pending rotation.

- [ ] **Step 1: Write filesystem/crash-path RED tests**

Pin strict files:

```text
attestation.next.key          root:root 0600 exactly 32 bytes
attestation-rotation.json     root:root 0600 bounded JSON receipt
attestation.previous.key      root:root 0600 exactly 32 bytes, only during post-activation acceptance
```

Tests cover symlink rejection, wrong owner/mode/type, existing mismatched pending seed/receipt, idempotent resume with same rotation token, and refusal to start a different rotation while one is pending.

- [ ] **Step 2: Run policy-trust RED x2**

```bash
.venv/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py -k 'attestation_rotation' -q
.venv313/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py -k 'attestation_rotation' -q
```

- [ ] **Step 3: Implement descriptor-safe pending state**

All helpers execute under `policy_transaction_lock()`. Generation/read state comes from a new root metadata file `trust-generations.json` with strict schema:

```json
{"version":1,"attestation_generation":1,"authority_generation":1}
```

Existing bound hosts without the file are interpreted as generation `1` and the file is materialized only during the first rotation under the same lock. Promotion performs: preserve current seed as `attestation.previous.key` -> atomically replace active seed with `attestation.next.key` -> update generation metadata -> fsync directory. It never deletes the previous seed until fresh post-rotation acceptance.

- [ ] **Step 4: Implement HTTP orchestration and recovery**

`rotate_root_attestation()` must:

1. require `geteuid()==0`, verified `https://`, nonblank combined token;
2. parse `rotation_id` from token and load current root trust;
3. create/reuse the exact pending new seed + receipt;
4. sign/send stage with CURRENT active key;
5. sign/send activation with NEW pending key;
6. on lost/ambiguous activation response call signed status with NEW pending key;
7. only if Hub says `activated` for exact target key/generation, promote locally;
8. perform a fresh signed status/root-attestation acceptance using the now-active new key;
9. clear previous/pending files only after acceptance.

A Hub/network failure at any earlier point leaves durable pending state and active current seed untouched where possible; rerunning the same token resumes. A different token while pending fails closed. `trust-rotate-attestation-abort` signs `AttestationRotationAbortV1` with the still-active CURRENT key, asks Hub to CAS `issued|staged -> aborted`, then deletes only `attestation.next.key` and the pending receipt after Hub confirms `aborted`. It must refuse local cleanup if Hub reports `activated`. If the mutation token has expired, signed status is used first; a non-activated expired record is cryptographically dead and may then be cleaned locally, while `activated` follows the normal promotion/recovery path.

- [ ] **Step 5: Run GREEN x2**

```bash
.venv/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py tests/test_agent_runtime.py -q
.venv313/bin/python -B -m pytest tests/test_policy_trust.py tests/test_agent_cli.py tests/test_agent_runtime.py -q
```

- [ ] **Step 6: Commit**

```bash
git add agent/sentinel_bs_agent/policy_trust.py agent/sentinel_bs_agent/runtime.py agent/sentinel_bs_agent/main.py tests/test_policy_trust.py tests/test_agent_cli.py
git commit -m "feat(trust): rotate root attestation key safely"
```

---

### Task 5: End-to-end acceptance, regression gates and checkpoint

**Files:**
- Modify: `tests/test_m5b_policy_manager_integration.py`
- Modify: `tests/test_policy_apply_integration.py`
- Modify: `tests/test_authenticated_agent_ws.py` only if ordinary-auth regression coverage needs an explicit assertion.
- Modify: `tests/test_mcp_server.py` to pin the unchanged public 10-tool surface.
- Modify after source acceptance: `docs/HANDOFF.md`
- Modify after source acceptance: `docs/superpowers/plans/2026-09-19-m7-product-finish-line.md`

**Interfaces:** No new production interfaces. This task proves the complete 7C2a state machine and existing policy behavior.

- [ ] **Step 1: Add end-to-end RED tests before final integration code adjustments**

One integration scenario must prove:

```text
generation 1 / old key -> stage -> staged / old key still ordinary-active
-> activate with new key -> generation 2 / new key ordinary-active
-> old key ordinary attestation rejected
-> exact activation retry before TTL returns generation 2
-> retry after TTL rejected
-> restart/reload root material preserves generation 2
```

A second scenario revokes the host after stage and proves activation/status cannot change terminal trust.

A third scenario simulates lost activation HTTP response after Hub commit and proves signed status + local promotion converges to generation 2 without Agent credential replacement.

Also add/retain an explicit assertion in `tests/test_mcp_server.py` that the public MCP tool-name set is unchanged and has length exactly `10`; no trust-rotation HTTP/CLI path appears as an MCP tool.

- [ ] **Step 2: Run focused 7C2a gate on both runtimes**

```bash
.venv/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_storage.py tests/test_enrollment.py tests/test_hub_cli.py tests/test_policy_trust.py tests/test_agent_cli.py tests/test_m5b_policy_manager_integration.py tests/test_policy_apply_integration.py -k 'attestation_rotation or trust_generation' -q
.venv313/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_storage.py tests/test_enrollment.py tests/test_hub_cli.py tests/test_policy_trust.py tests/test_agent_cli.py tests/test_m5b_policy_manager_integration.py tests/test_policy_apply_integration.py -k 'attestation_rotation or trust_generation' -q
```

Expected: all PASS.

- [ ] **Step 3: Run affected regression gate x2**

```bash
.venv/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_policy_trust.py tests/test_policy_apply_root.py tests/test_policy_apply_integration.py tests/test_m5b_policy_manager_integration.py tests/test_storage.py tests/test_enrollment.py tests/test_host_lifecycle.py tests/test_agent_cli.py tests/test_agent_runtime.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_authenticated_agent_ws.py -q
.venv313/bin/python -B -m pytest tests/test_policy_crypto.py tests/test_policy_trust.py tests/test_policy_apply_root.py tests/test_policy_apply_integration.py tests/test_m5b_policy_manager_integration.py tests/test_storage.py tests/test_enrollment.py tests/test_host_lifecycle.py tests/test_agent_cli.py tests/test_agent_runtime.py tests/test_hub_cli.py tests/test_panel_lifecycle.py tests/test_authenticated_agent_ws.py -q
```

- [ ] **Step 4: Run full source/hygiene gate x2**

```bash
.venv/bin/python -B -m pytest tests -q
.venv313/bin/python -B -m pytest tests -q
.venv/bin/pip check
.venv313/bin/pip check
PYTHONPYCACHEPREFIX=/tmp/sentinel-bs-pyc312 .venv/bin/python -m compileall -q agent hub shared tools
PYTHONPYCACHEPREFIX=/tmp/sentinel-bs-pyc313 .venv313/bin/python -m compileall -q agent hub shared tools
systemd-analyze verify deploy/systemd/*.service deploy/systemd/*.socket
git diff --check
git diff --cached --check
```

- [ ] **Step 5: Security self-review before source commit/push**

Verify manually from the diff that:

- no endpoint path accepts Agent credential as trust authority;
- old key is unavailable for ordinary policy attestation after activation;
- new key cannot activate without old-key stage proof and exact staged record;
- token expiry is checked before every exact mutation retry;
- status proof cannot mutate state;
- terminal/revoke transitions invalidate outstanding rotations;
- no audit/log output contains token, signature or private seed;
- `.bak.*` and `.sentinel-edit-backups/` remain untracked and unstaged.

Any BLOCKER/IMPORTANT becomes a new failing regression test before fix.

- [ ] **Step 6: Commit/push source, then update control docs**

Stage only intentional source/test files, commit as `feat(trust): complete attestation key rotation`, push explicitly to `feature/m5b-policy-manager`, verify the remote SHA via GitHub, then update `docs/HANDOFF.md`, the M7 finish-line plan, Draft PR #1 and Asana M7.7 with exact test evidence. Keep `RELEASE_READY=NOT_VERIFIED` and production untouched.
