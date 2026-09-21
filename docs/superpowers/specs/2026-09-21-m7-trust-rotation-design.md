# M7 Task 7C2 — Trust Rotation Design

Date: 2026-09-21
Status: CTO design checkpoint
Scope: Sentinel_BS host-attestation and Hub policy-authority trust rotation

## 1. Intent and success criteria

Task 7C2 closes the trust-rotation gap left intentionally open by M5B-1. Rotation must never make the Agent credential sufficient to register, replace, clear, or recover either trust anchor. The existing root administration channel, host attestation key, Hub policy-authority key, policy transaction lock, root filesystem invariants, strict signed models, SQLite transactions and audit log remain the foundation.

Success means:

- an existing trusted non-terminal host can rotate its root attestation key without changing `host_id` or Agent credential;
- the Hub policy authority can rotate across a live fleet one host at a time without requiring an all-host simultaneous cutover;
- every accepted rotation advances a durable monotonic generation and cannot be replayed to an older generation;
- failures between local and Hub steps leave a fail-closed, recoverable pending state rather than silently widening trust or permanently stranding the host;
- ordinary policy attest/apply accepts exactly the host's active binding; overlap exists only for the exact bounded rotation state, never as a generic "either key is trusted" policy;
- terminal hosts fail closed and revocation invalidates outstanding rotation state;
- rotation tokens, private seeds and credentials are never written to audit or normal logs;
- no new public MCP tool, arbitrary shell path, browser bypass, or Agent-credential trust replacement path is introduced.

## 2. Existing invariants reused

Current M5B-1 trust has two independent Ed25519 directions:

1. Host attestation key: private seed is root-only on each host; Hub stores the public key and key id bound to `host_id`.
2. Hub policy authority: Hub owns the private seed; each host root pins one authority public key and key id.

`policy_transaction_lock()` already serializes root trust/config transactions. `load_root_trust()` already fails closed on owner/mode/type/key mismatch. Policy mutation already requires root attestation and authority-key matching. 7C2 extends these invariants; it does not replace them.

## 3. Rejected approaches

### 3.1 Fleet-wide big-bang authority switch

Rejected. Swapping the Hub signing seed and every host pin in one maintenance step has no cross-host atomicity. One offline or failed host can be stranded and policy control becomes dependent on timing rather than durable state.

### 3.2 Generic dual-trust acceptance

Rejected. Allowing ordinary policy operations to accept old OR new keys would turn overlap into a permanent downgrade surface. Old keys are usable only inside an exact pending rotation generation/replay record.

### 3.3 New CA/PKI subsystem

Rejected. Sentinel_BS already has the required Ed25519 trust directions and root administration channel. A CA adds lifecycle, revocation and secret-management complexity without solving a demonstrated need.

## 4. Durable generations

Trust generations are explicit and monotonic.

Per host:

- `attestation_generation`: `0` when unbound, `1` for an existing/initial binding, increments by exactly one on successful attestation rotation;
- `authority_generation`: generation of the Hub authority pinned for that host; initial existing binding is `1`, then follows the Hub authority campaign generation.

Schema migration backfills existing non-null bindings to generation `1`. A rotation request carries `expected_generation` and `target_generation = expected + 1`; storage performs CAS under `BEGIN IMMEDIATE`. Generation never decrements. After activation, returning to an older key is not rollback; it requires a new higher-generation rotation.

## 5. Shared rotation state

A bounded `trust_rotation_tokens` ledger stores only non-secret control state:

- hash of the one-time token;
- `host_id`;
- rotation kind: `attestation` or `authority`;
- expected and target generation;
- expected current key id;
- target key id and public key when known;
- expiry;
- state: `issued`, `staged`, `activated`, `aborted`;
- timestamps.

For attestation rotation the row also retains the expected old attestation public key needed to verify an exact retry after the host binding changes. No private seed or plaintext token is persisted.

Outstanding rows are bounded by TTL and host/kind uniqueness. Terminal host transition consumes/invalidates all non-terminal rotation rows.

## 6. Signed V1 control objects

New shared strict models use canonical bytes and existing `SignatureEnvelopeV1` helpers.

### 6.1 Attestation rotation stage proof

Root signs with the CURRENT host attestation private key:

- version/kind;
- `rotation_id`;
- `host_id`;
- token digest, never plaintext token;
- current attestation key id;
- new attestation public key + derived key id;
- expected/target generation;
- issued/expires timestamps.

Hub verifies against the binding captured when the token was issued and stages the exact new public binding.

### 6.2 Attestation rotation activation proof

Root signs with the NEW pending attestation private key:

- exact `rotation_id`, host, target key id and target generation;
- Hub-provided random activation nonce;
- issued/expires timestamps.

Hub atomically changes the active host binding only after this proof. Exact duplicate activation returns the committed state while the token is valid; stale generation or a different key fails closed.

### 6.3 Authority rotation authorization

Hub signs with the host's CURRENT pinned policy authority:

- exact `rotation_id` and `host_id`;
- old/new authority key ids;
- new authority public key;
- expected/target authority generation;
- random nonce;
- issued/expires timestamps.

Agent root verifies this envelope with the current pinned authority before staging the new public key.

### 6.4 Authority activation attestation

After local staging/switch, root signs with the unchanged host attestation key:

- exact rotation id/host id;
- new authority key id and target generation;
- authorization nonce;
- issued/expires timestamps.

Hub uses this proof to CAS the host's `authority_key_id` and generation.

### 6.5 Recovery/status proof

A read-only rotation-status request never changes trust and therefore does not require a still-live mutation token. It is bound to `rotation_id + host_id + client_nonce` and signed by a root key that is already part of that exact durable rotation record: the staged/new attestation key for attestation rotation, or the host attestation key for authority rotation. Hub verifies the proof against the stored rotation/current binding and returns only state, generations and key ids. This is the crash-recovery path after a mutation token has expired; Agent credential alone cannot query or finalize trust state.

## 7. 7C2a — host attestation key rotation

Operator flow remains root-admin and explicit:

1. Hub root mints a short-lived host-scoped `attestation-rotate` token. Host must exist, be non-terminal and already trusted.
2. Agent root acquires `policy_transaction_lock` and durably creates `attestation.next.key` plus a private pending rotation receipt before network mutation. Existing `attestation.key` remains active.
3. Agent sends the stage request over verified HTTPS, signed by the current attestation key.
4. Hub verifies token, current binding and generation, then stores the exact staged new public key and returns a random activation nonce.
5. Agent proves possession of `attestation.next.key` by signing the activation object.
6. Hub atomically changes the host public binding + key id + generation.
7. Agent atomically promotes `attestation.next.key` to `attestation.key`, preserving the previous seed only inside a root-only bounded recovery file until fresh new-key attestation acceptance succeeds.
8. Agent performs a fresh root-attestation round trip with the new key. On success the previous recovery file and pending receipt are retired/fsynced.

Crash/lost-response recovery:

- before Hub activation: old key remains authoritative; pending next seed is durable and the exact stage/activation can be retried;
- after Hub activation but before local promotion: Hub current binding is new, ordinary policy mutation fails closed, but the durable pending next private key can query/confirm the already-active binding and finish promotion without needing the old Agent credential;
- after local promotion: fresh new-key attestation is the acceptance gate.

Abort is allowed only before Hub activation. After activation, rollback to the previous key is forbidden; recovery is a new `generation + 1` rotation.

## 8. 7C2b — Hub policy-authority rotation

Authority rotation is a fleet campaign, but host cutover is per-host.

### 8.1 Hub authority keyring

During a campaign the Hub may load exactly two policy authority private keys:

- current canonical seed;
- one staged next seed.

`PolicyControlService` selects the signer by the host's persisted `authority_key_id`, not by a global implicit key. If the persisted key id is not present in the bounded keyring, policy mutation fails closed.

New enrollments continue to use the canonical current key until campaign promotion. This may add a host to the remaining migration set; promotion is therefore gated by an exact DB scan rather than a cached fleet list.

### 8.2 Campaign and per-host cutover

1. Hub root creates `policy-signing.next.seed` as a root-owned bounded security file and records the next public key/id and `current_generation + 1` in durable campaign state. Existing current seed is unchanged.
2. For one non-terminal host, Hub creates a short-lived authority-rotation token bound to its current authority id/generation and the campaign target.
3. Agent root requests the signed authority-rotation authorization using the token plus current host-attestation proof.
4. Root verifies the authorization with its CURRENT pinned authority and durably writes `policy-authority.next.pub` plus a pending receipt under `policy_transaction_lock`.
5. Root atomically promotes the new authority public key locally while retaining the previous public key only for exact rotation recovery/control verification. Ordinary policy apply never accepts both.
6. Root sends the authority activation attestation signed by the host attestation key. Hub CAS-updates that host to the new authority key id/generation.
7. Hub immediately uses the new private signer for that host. Fresh policy-state challenge/attestation plus a harmless signed authorization verification is the per-host acceptance gate.

If the activation request fails before Hub commit, the host is temporarily fail-closed for policy mutation but can retry because the attestation key still authenticates the root and the previous authority public key is retained solely for the exact pending rotation. If Hub commits and the response is lost, local and Hub are already on the new authority; retry/status confirmation is idempotent.

### 8.3 Campaign promotion and retirement

The staged next key may become canonical only when a fresh transaction proves:

- every non-terminal trusted host uses the target authority key/generation;
- no outstanding authority rotation references the old key;
- no active policy apply/reconciliation incident is in flight.

Promotion atomically makes the next seed canonical for future enrollment/restart and moves the old seed to a root-only previous/recovery location. The previous seed is not loaded for ordinary policy operations after promotion. Final retirement/deletion is a separate root-only action after deterministic backup/restart verification; it is never automatic.

## 9. Authorization and terminal-state fences

- Agent credential alone cannot mint, stage, activate, abort, recover or inspect secret rotation material.
- Token creation is Hub root/operator tooling; browser exposure is not required for 7C2.
- HTTP stage/activate/status endpoints require the rotation token where mutating plus cryptographic proof from the currently trusted root key direction.
- `DISABLED`/`REVOKED` hosts cannot create or advance rotations.
- Revoke consumes all pending trust-rotation tokens/state and prevents exact-retry activation.
- A host with unresolved trust rotation is read-only for Policy Manager mutation until alignment is proven.

## 10. Local filesystem contract

All trust writes are under the existing root-owned trust directory and `policy_transaction_lock`.

New temporary/pending files are strict regular non-symlink files, root-owned, fixed mode and bounded size. Writes use descriptor-safe create/replace + file fsync + directory fsync. Private pending attestation seeds are `0600`; public authority files/metadata are `0644` unless an existing stricter contract requires otherwise.

Normal release upgrade preserves active, previous and pending trust/rotation files byte-for-byte. Installer must never generate or discard rotation state during upgrade.

## 11. Audit and redaction

Audit operations are bounded and filterable:

- `trust_rotate_attestation_stage`
- `trust_rotate_attestation_activate`
- `trust_rotate_authority_stage`
- `trust_rotate_authority_activate`
- `trust_rotate_authority_promote`
- `trust_rotate_abort`

Allowed args are only host id correlation, rotation kind/id, generations and key ids. Never audit plaintext tokens, private seeds, signatures, credentials or security-file contents.

## 12. TDD / acceptance matrix

7C2a must prove on Python 3.12 and 3.13:

- old-key stage proof required; Agent credential cannot replace trust;
- new-key possession required for activation;
- generation CAS/replay/stale token fail closed;
- exact retry does not create a second generation;
- TTL applies to consumed retries;
- crash/lost-response checkpoints recover from durable pending state;
- terminal/revoke fencing clears pending state;
- root filesystem symlink/owner/mode/partial-write failures fail closed;
- fresh post-rotation root attestation verifies with the new key and old key no longer authenticates ordinary state.

7C2b must additionally prove:

- bounded current+next Hub keyring only;
- signer selection follows each host's persisted authority id;
- one host may use new while another still uses old during campaign;
- ordinary policy apply never accepts previous authority on a migrated host;
- promotion refuses while any non-terminal host references old, any rotation is pending, or policy apply/reconciliation is active;
- restart during campaign reloads exactly the same current+next key ids and durable generations;
- promotion/restart leaves new canonical key exact and old ordinary signer unavailable;
- public MCP remains exactly 10 tools.

After each sub-slice: focused RED/GREEN, affected dual-runtime gate, full dual-runtime source gate, pip check x2, forced compileall x2 outside worktree, systemd verify and diff-check. Production remains untouched until the later Task 7 controlled rollout gate.
