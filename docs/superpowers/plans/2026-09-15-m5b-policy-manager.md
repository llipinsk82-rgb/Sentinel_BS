# M5B-1 Policy Manager Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Deliver owner-only Policy Manager for Sentinel_BS that edits Commands, Paths, Services, Capabilities and Limits without restarting the Agent or reconnecting MCP, while keeping policy authority rooted in root-attested state and preserving the exact 10-tool public MCP surface.

**Architecture:** The browser never writes YAML and the Agent is never trusted as the policy authority. Hub obtains a fresh root-signed state attestation, performs review/diff/risk/owner checks, signs an exact desired-policy authorization, and the root helper performs locked CAS + replay protection + atomic write. Agent only transports control frames and publishes the newly loaded runtime policy/limits; Hub marks `applied` only after a fresh post-apply root attestation matches the desired config digest.

**Tech Stack:** Python 3.12/3.13, FastAPI/Starlette, Pydantic v2, Jinja2 + local HTMX, PyYAML, `cryptography` Ed25519, SQLite, systemd socket activation.

**Spec:** `docs/superpowers/specs/2026-09-15-m5b-policy-manager-architecture.md`

## Global Constraints

- Public MCP remains exactly 10 tools and existing schemas remain unchanged.
- Protocol envelope remains version `1`; policy control is enabled only after mutual `policy_manager_v1` negotiation.
- Agent `config_revision` is telemetry only; all security/CAS decisions use root-attested `config_digest`.
- `PolicyDocumentV1` and all signed models are strict (`extra='forbid'`) and use one shared canonical serializer.
- Agent is treated as potentially compromised; it cannot establish trusted baseline or authoritative apply success.
- Root helper owns attestation/apply authority, locking, replay ledger and atomic config write.
- Existing `/etc/sentinel-bs/config.yaml` is preserved byte-for-byte during normal upgrades.
- Policy Manager mutation routes exist only with Cloudflare Access auth + non-empty owner-sub allowlist + exact Origin + valid CSRF.
- No auto-save, force overwrite, offline mutation queue, blind retry or replay of unknown applies.
- UI follows `DESIGN.md`, `UX-CONTRACT.md`, and `docs/superpowers/specs/2026-09-15-m5b-policy-manager-ux-design.md`.
- Every task follows RED → minimal GREEN → focused regression → commit. Do not combine unrelated tasks.

---

### Task 1: Shared strict policy/config models and canonical bytes

**Files:**
- Create: `shared/sentinel_bs_shared/policy_control.py`
- Test: `tests/test_policy_control_models.py`
- Modify: `shared/sentinel_bs_shared/__init__.py` only if export convenience is needed.

**Interfaces:**
- Produces `FeatureSetV1`, `CommandRuleV1`, `PathRuleV1`, `ServiceRuleV1`, `LimitsV1`, `PolicyDocumentV1`, `AgentConfigV1`.
- Produces `canonical_bytes(model) -> bytes`, `sha256_digest(model) -> str`, `normalize_posix_path(value: str) -> str`.
- Later tasks MUST use these functions instead of private JSON/hash implementations.

- [ ] **Step 1: Write RED tests for exact schema and lexical path normalization**

```python
from pydantic import ValidationError
from sentinel_bs_shared.policy_control import AgentConfigV1, PolicyDocumentV1, normalize_posix_path


def test_signed_path_normalization_is_lexical_and_host_independent():
    assert normalize_posix_path('/opt//app/./x/../repo') == '/opt/app/repo'
    assert normalize_posix_path('/') == '/'
    with pytest.raises(ValueError):
        normalize_posix_path('/../../etc')


def test_agent_config_v1_rejects_unknown_feature_and_unknown_top_level():
    payload = {
        'version': 'agent-config-v1',
        'agent': {'label': 'os2'},
        'features': {
            'exec': True, 'script_run': False, 'files': True,
            'services': False, 'git': True, 'heartbeat': True,
            'shell': True,
        },
        'commands': [], 'paths': [], 'services': [],
        'limits': {
            'max_timeout_seconds': 120, 'max_output_bytes': 65536,
            'max_read_bytes': 262144, 'max_write_bytes': 262144,
            'max_parallel_jobs': 2, 'job_cache_size': 128,
        },
    }
    with pytest.raises(ValidationError):
        AgentConfigV1.model_validate(payload)
```

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_control_models.py
```
Expected: FAIL because `sentinel_bs_shared.policy_control` does not exist.

- [ ] **Step 3: Implement strict bounded models and canonicalization**

Implementation requirements:

```python
class StrictModel(BaseModel):
    model_config = ConfigDict(extra='forbid', frozen=True)


def canonical_bytes(model: BaseModel) -> bytes:
    normalized = _normalize_strings_nfc(model.model_dump(mode='json'))
    return json.dumps(
        normalized,
        sort_keys=True,
        separators=(',', ':'),
        ensure_ascii=False,
        allow_nan=False,
    ).encode('utf-8')


def sha256_digest(model: BaseModel) -> str:
    return hashlib.sha256(canonical_bytes(model)).hexdigest()
```

Use the exact six feature keys and six limits from the approved spec. Reject duplicate normalized command/path/service names, duplicate subcommands/actions, bool-as-int, unsupported service actions, relative paths and path escapes above `/`.

- [ ] **Step 4: Add known canonical-byte/digest fixtures**

Use a fixed complete `AgentConfigV1` fixture and assert exact canonical bytes + SHA-256. Include NFC-equivalent Unicode, explicit false feature values and defaults-vs-explicit normalization.

- [ ] **Step 5: Run GREEN and focused regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_control_models.py tests/test_policy.py tests/test_agent_config.py
```
Expected: all PASS; existing legacy `ConfigManager` behavior remains unchanged in this task.

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add shared/sentinel_bs_shared/policy_control.py tests/test_policy_control_models.py
sudo git -c safe.directory=$PWD commit -m 'feat: add strict policy control models'
```

---

### Task 2: Exact signed-object crypto and policy-control wire protocol

**Files:**
- Create: `shared/sentinel_bs_shared/policy_crypto.py`
- Modify: `shared/sentinel_bs_shared/protocol.py`
- Test: `tests/test_policy_crypto.py`
- Test: `tests/test_protocol.py`

**Interfaces:**
- Produces exact `SignatureEnvelopeV1`, `PolicyStateAttestationSignedV1`, `PolicyApplyAuthorizationV1`, `PolicyConfirmationBindingV1`.
- Produces `sign_model(private_key, model, key_id) -> SignatureEnvelopeV1` and `verify_signed_model(public_key, envelope, model_type) -> model`.
- Adds exact `POLICY_STATE_CHALLENGE`, `POLICY_STATE_ATTESTATION`, `POLICY_APPLY`, `POLICY_APPLY_RESULT` message types and strict payload models.

- [ ] **Step 1: Write RED signature and tamper tests**

```python
PRIVATE = bytes(range(32))

def test_signature_roundtrip_and_tamper_rejection():
    model = PolicyConfirmationBindingV1(
        review_id='00000000-0000-0000-0000-000000000001',
        host_id='00000000-0000-0000-0000-000000000002',
        operator_subject='owner-sub',
        expected_config_digest='11' * 32,
        desired_config_digest='22' * 32,
        risk_class='expands_access',
        expires_at=2_000_000_000,
    )
    envelope = sign_model(ed25519_private_key(PRIVATE), model, key_id_for_public_key(...))
    assert verify_signed_model(..., envelope, PolicyConfirmationBindingV1) == model
    with pytest.raises(SignatureValidationError):
        verify_signed_model(..., envelope.model_copy(update={'payload_b64u': envelope.payload_b64u[:-1] + 'A'}), PolicyConfirmationBindingV1)
```

- [ ] **Step 2: Write RED protocol negotiation tests**

Assert legacy HELLO/PONG still works with `payload={}` and new peers mutually negotiate only exact `policy_manager_v1`. Assert new payload models reject extra fields, invalid UUIDs, bad digest casing/length and Agent result status `applied`.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_crypto.py tests/test_protocol.py
```

- [ ] **Step 4: Implement crypto and protocol minimally**

Use Ed25519 from `cryptography`; derive key ID as `ed25519-sha256:<sha256(raw_public_key)>`. Verification must decode payload bytes, validate the expected strict model, re-canonicalize it and require exact byte equality before signature acceptance.

- [ ] **Step 5: Run GREEN + old protocol regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_crypto.py tests/test_protocol.py tests/test_agent_client.py tests/test_hub_agent_ws.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add shared/sentinel_bs_shared/policy_crypto.py shared/sentinel_bs_shared/protocol.py tests/test_policy_crypto.py tests/test_protocol.py
sudo git -c safe.directory=$PWD commit -m 'feat: add signed policy protocol'
```

---

### Task 3: Managed-config compatibility and trusted config digest

**Files:**
- Modify: `agent/sentinel_bs_agent/config.py`
- Test: `tests/test_agent_config.py`
- Test: `tests/test_production_profiles.py`

**Interfaces:**
- `AgentConfigSnapshot` gains `managed_config: AgentConfigV1 | None`, `config_digest: str | None`, `policy_manager_compatible: bool`.
- Existing legacy parsing and `capabilities_hash` remain for M5B-0 compatibility.
- Strict managed parsing does not make legacy/unknown configs fail the Agent; it marks them read-only for Policy Manager.

- [ ] **Step 1: Write RED compatibility tests**

```python
def test_known_production_config_gets_stable_managed_digest(tmp_path):
    snapshot = ConfigManager(path).load()
    assert snapshot.policy_manager_compatible is True
    assert snapshot.config_digest == sha256_digest(snapshot.managed_config)


def test_legacy_unknown_feature_remains_runnable_but_not_policy_mutable(tmp_path):
    path.write_text('features:\n  ping: true\n')
    snapshot = ConfigManager(path).load()
    assert snapshot.capabilities == ['ping']
    assert snapshot.policy_manager_compatible is False
    assert snapshot.config_digest is None
```

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_config.py tests/test_production_profiles.py
```

- [ ] **Step 3: Implement strict managed projection without regressing legacy parser**

Parse YAML once; preserve current `_validate()` for runtime compatibility, then separately attempt strict `AgentConfigV1` projection. Only exact schema produces managed digest.

- [ ] **Step 4: Run GREEN/full config regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_config.py tests/test_example_profiles.py tests/test_production_profiles.py tests/test_policy.py
```

- [ ] **Step 5: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/config.py tests/test_agent_config.py tests/test_production_profiles.py
sudo git -c safe.directory=$PWD commit -m 'feat: expose trusted managed config digest'
```

---

### Task 4: Config-preserving Agent upgrades

**Files:**
- Modify: `tools/install.py`
- Test: `tests/test_installer_layout.py`
- Test: `tests/test_installer_runtime_immutability.py`

**Interfaces:**
- First install: config absent → `config_source` required and validated.
- Upgrade: existing valid config present → `config_source` omitted; existing file remains byte-identical.
- Passing replacement config on normal upgrade is rejected rather than silently overwriting policy.

- [ ] **Step 1: Write RED first-install/upgrade tests**

```python
def test_agent_upgrade_preserves_existing_managed_config_byte_for_byte(...):
    before = config_path.read_bytes()
    install_release(next_release, target_root=root, role='agent', config_source=None, ...)
    assert config_path.read_bytes() == before


def test_agent_upgrade_rejects_unsolicited_replacement_config(...):
    with pytest.raises(InstallError, match='upgrade.*config'):
        install_release(next_release, role='agent', config_source=stale_repo_config, ...)
```

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_installer_layout.py tests/test_installer_runtime_immutability.py
```

- [ ] **Step 3: Implement explicit first-install versus upgrade branch**

Determine first install from persistent config existence, not release directory existence. Preserve ownership/mode checks. Do not add schema migration in this task.

- [ ] **Step 4: Run GREEN + packaging gate**

```bash
sudo .venv/bin/python -m pytest -q tests/test_installer_layout.py tests/test_installer_runtime_immutability.py tests/test_standalone_installer.py tests/test_release_bundle.py
```

- [ ] **Step 5: Commit**

```bash
sudo git -c safe.directory=$PWD add tools/install.py tests/test_installer_layout.py tests/test_installer_runtime_immutability.py
sudo git -c safe.directory=$PWD commit -m 'fix: preserve agent policy across upgrades'
```

---

### Task 5: Live runner limit publication and one runtime config lock

**Files:**
- Modify: `agent/sentinel_bs_agent/job_runner.py`
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Test: `tests/test_agent_jobs.py`
- Test: `tests/test_agent_runtime.py`

**Interfaces:**
- Add a resizable admission gate rather than replacing/cancelling running jobs.
- Add `AgentJobRunner.apply_policy(policy, *, max_parallel, cache_size)`.
- Add one runtime publication path that atomically updates policy, limits, client snapshot and telemetry snapshot.

- [ ] **Step 1: Write RED live-resize tests**

Test decrease `2 → 1`: two already-running jobs continue; a third does not start until active count drops below one. Test increase `1 → 3` immediately releases waiting admissions. Test cache shrink retains newest terminal entries.

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_jobs.py tests/test_agent_runtime.py
```

- [ ] **Step 3: Implement resizable gate and shared publication lock**

Do not mutate executor for already admitted jobs; capture executor snapshot after admission. `publish_loaded_config()` computes strict managed digest, applies runner controls, updates current snapshot/client, then permits telemetry.

- [ ] **Step 4: Run GREEN + job regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_jobs.py tests/test_agent_runtime.py tests/test_executor.py
```

- [ ] **Step 5: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/job_runner.py agent/sentinel_bs_agent/runtime.py tests/test_agent_jobs.py tests/test_agent_runtime.py
sudo git -c safe.directory=$PWD commit -m 'feat: publish policy and limits atomically'
```

---

### Task 6: Root trust bootstrap and root-attested state

**Files:**
- Create: `agent/sentinel_bs_agent/policy_trust.py`
- Modify: `agent/sentinel_bs_agent/privileged.py`
- Modify: `hub/sentinel_bs_hub/enrollment.py`
- Modify: `hub/sentinel_bs_hub/storage.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Test: `tests/test_policy_trust.py`
- Test: `tests/test_enrollment.py`
- Test: `tests/test_privileged_helper.py`

**Interfaces:**
- New enrollment optionally binds host attestation public key atomically with one-time token consumption.
- Existing host migration uses a separate single-use host-scoped root/admin token; Agent credential cannot bind/replace trust.
- Root helper supports state-attestation challenge under the shared root lock.

- [ ] **Step 1: Write RED bootstrap theft-prevention tests**

Assert Agent credential alone cannot register or replace attestation key. Assert consumed enrollment token cannot be reused with another key. Assert existing binding is immutable in M5B-1.

- [ ] **Step 2: Write RED root state-attestation tests**

Use temp trusted root with strict modes. Challenge must return a valid `SignatureEnvelopeV1` over exact `PolicyStateAttestationSignedV1`; wrong host/nonce/expired challenge fails closed.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_trust.py tests/test_enrollment.py tests/test_privileged_helper.py
```

- [ ] **Step 4: Implement trusted-file validation and attestation**

Validate regular file/no symlink, owner/mode, trusted parent and exact key sizes. Root helper uses the same shared canonical models and signer; Agent never receives the private attestation seed.

- [ ] **Step 5: Run GREEN + auth regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_trust.py tests/test_enrollment.py tests/test_privileged_helper.py tests/test_authenticated_agent_ws.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/policy_trust.py agent/sentinel_bs_agent/privileged.py hub/sentinel_bs_hub/enrollment.py hub/sentinel_bs_hub/storage.py hub/sentinel_bs_hub/app.py tests/test_policy_trust.py tests/test_enrollment.py tests/test_privileged_helper.py
sudo git -c safe.directory=$PWD commit -m 'feat: add root policy attestation trust'
```

---

### Task 7: Hub↔Agent policy feature negotiation and challenge relay

**Files:**
- Modify: `agent/sentinel_bs_agent/client.py`
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `hub/sentinel_bs_hub/sessions.py`
- Test: `tests/test_agent_client.py`
- Test: `tests/test_hub_agent_ws.py`
- Create: `tests/test_policy_state_integration.py`

**Interfaces:**
- New Agent advertises `policy_manager_v1`; old Hub legacy PONG disables feature.
- Hub records negotiated control features per live session.
- Hub challenge is relayed to helper; attestation is relayed back opaque to Hub verifier.

- [ ] **Step 1: Write RED compatibility matrix**

Cover old Agent↔new Hub, new Agent↔old-Hub-shaped legacy PONG, new Agent↔new Hub, malformed non-empty PONG payload. No unnegotiated policy frame is sent.

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_client.py tests/test_hub_agent_ws.py tests/test_policy_state_integration.py
```

- [ ] **Step 3: Implement negotiation and challenge relay only**

No apply path in this task. Session feature state must be generation-bound so stale reconnects cannot satisfy a current challenge.

- [ ] **Step 4: Run GREEN + M5B-0 session regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_client.py tests/test_hub_agent_ws.py tests/test_sessions.py tests/test_policy_state_integration.py tests/test_m3a_mcp_integration.py
```

- [ ] **Step 5: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/client.py agent/sentinel_bs_agent/runtime.py hub/sentinel_bs_hub/app.py hub/sentinel_bs_hub/sessions.py tests/test_agent_client.py tests/test_hub_agent_ws.py tests/test_policy_state_integration.py
sudo git -c safe.directory=$PWD commit -m 'feat: negotiate policy state control plane'
```

---

### Task 8: Root signed apply, locked CAS, replay ledger and atomic write

**Files:**
- Modify: `agent/sentinel_bs_agent/policy_trust.py`
- Modify: `agent/sentinel_bs_agent/privileged.py`
- Test: `tests/test_policy_apply_root.py`
- Test: `tests/test_privileged_helper.py`

**Interfaces:**
- Helper accepts exact signed `PolicyApplyAuthorizationV1` only.
- One OS lock covers attestation read and apply transaction.
- Durable replay ledger rejects duplicate `request_id` across helper restart.
- Returns bounded `helper_success|conflict|failed` metadata; no raw config/signature reason in logs.

- [ ] **Step 1: Write RED security matrix**

Test bad signature, wrong key/host, expired authorization, desired digest mismatch, current CAS mismatch, replay after helper restart, symlink config/trust files, concurrent two-applies-same-base and atomic-write failure preserving previous bytes.

- [ ] **Step 2: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_apply_root.py tests/test_privileged_helper.py
```

- [ ] **Step 3: Implement descriptor-hardened transaction**

Lock sequence must be: trusted open/read → digest → replay check → signature/time/host/key verification → desired complete config reconstruction → validate/digest → temp inode `fchown/fchmod/fsync` → atomic rename → dir fsync → replay ledger durable commit → response.

- [ ] **Step 4: Run GREEN + privileged execution regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_apply_root.py tests/test_privileged_helper.py tests/test_privileged_policy.py tests/test_executor.py
```

- [ ] **Step 5: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/policy_trust.py agent/sentinel_bs_agent/privileged.py tests/test_policy_apply_root.py tests/test_privileged_helper.py
sudo git -c safe.directory=$PWD commit -m 'feat: apply signed policy atomically'
```

---

### Task 9: Agent apply transport + authoritative post-apply attestation

**Files:**
- Modify: `agent/sentinel_bs_agent/runtime.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Create: `hub/sentinel_bs_hub/policy_control.py`
- Test: `tests/test_agent_runtime.py`
- Create: `tests/test_policy_apply_integration.py`

**Interfaces:**
- Agent sends only non-authoritative `POLICY_APPLY_RESULT(helper_success)` after local reload matches desired digest.
- Hub MUST issue fresh root challenge after result and marks `applied` only from matching root attestation.
- Missing/mismatched post-attestation becomes `unknown`, never success.

- [ ] **Step 1: Write RED compromised-Agent test**

Construct fake Agent that immediately sends forged `helper_success` without changing root state; assert Hub never marks applied and ends `unknown` after attestation mismatch/timeout.

- [ ] **Step 2: Write RED real apply path**

Use real temp helper + runtime + Hub. Apply a restrictive limit change; assert same WebSocket remains, runner uses new limit, Hub only marks applied after fresh signed state attestation.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_runtime.py tests/test_policy_apply_integration.py
```

- [ ] **Step 4: Implement minimal apply transport and verification orchestration**

Do not expose any MCP method. Result waiter must be registered before send; timeout/disconnect after send is `unknown` and never replayed.

- [ ] **Step 5: Run GREEN + reconnect regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_agent_runtime.py tests/test_policy_apply_integration.py tests/test_sessions.py tests/test_job_broker.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add agent/sentinel_bs_agent/runtime.py hub/sentinel_bs_hub/app.py hub/sentinel_bs_hub/policy_control.py tests/test_agent_runtime.py tests/test_policy_apply_integration.py
sudo git -c safe.directory=$PWD commit -m 'feat: verify policy apply with root attestation'
```

---

### Task 10: Hub durable policy state, diff/risk, review and unknown reconciliation

**Files:**
- Modify: `hub/sentinel_bs_hub/storage.py`
- Modify: `hub/sentinel_bs_hub/policy_control.py`
- Create: `tests/test_policy_control_service.py`
- Modify: `tests/test_storage.py`

**Interfaces:**
- Storage tables: trust binding, last verified snapshot, immutable review/apply ledger.
- `PolicyControlService.review(...)`, `apply(...)`, `reconcile_unknown(...)`.
- Deterministic risk classes `no_expansion|expands_access|high_risk`.

- [ ] **Step 1: Write RED diff/risk tests**

Cover command/service additions, `privileged false→true`, `r→rw`, broad RW roots, feature enable, limit increase/decrease, removals and mixed change taking highest risk.

- [ ] **Step 2: Write RED optimistic conflict / restart recovery tests**

Fresh attested digest differing from review base → conflict preserving draft. Hub startup converts `applying→unknown`; fresh attestation desired→applied-after-unknown-awaiting-owner-ack, expected→not-applied, other→conflict. Never auto-replay.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_control_service.py tests/test_storage.py
```

- [ ] **Step 4: Implement schema migrations and service**

Use transactions/CAS for one active mutation per host. Persist normalized desired document/diff/risk/actor/digests so browser cannot alter reviewed semantics.

- [ ] **Step 5: Run GREEN**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_control_service.py tests/test_storage.py tests/test_policy_apply_integration.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/storage.py hub/sentinel_bs_hub/policy_control.py tests/test_policy_control_service.py tests/test_storage.py
sudo git -c safe.directory=$PWD commit -m 'feat: persist reviewed policy mutations'
```

---

### Task 11: Owner authorization, Policy Manager settings, Origin and CSRF

**Files:**
- Modify: `hub/sentinel_bs_hub/panel/auth.py`
- Create: `hub/sentinel_bs_hub/panel/policy_security.py`
- Modify: `hub/sentinel_bs_hub/main.py`
- Modify: `hub/sentinel_bs_hub/app.py`
- Modify: `tools/install.py`
- Test: `tests/test_panel_auth.py`
- Create: `tests/test_policy_panel_security.py`
- Modify: `tests/test_installer_layout.py`

**Interfaces:**
- Settings: `SENTINEL_BS_POLICY_MANAGER_MODE`, `SENTINEL_BS_PANEL_PUBLIC_ORIGIN`, `SENTINEL_BS_PANEL_OWNER_SUBJECTS_FILE`, `SENTINEL_BS_PANEL_CSRF_SECRET_FILE`.
- Verified JWT `sub` is stored in request scope only; raw token/full claims never reach templates/audit.
- Mutation routes are not registered in mode `off`.

- [ ] **Step 1: Write RED fail-closed settings/owner tests**

Enabled mode must fail startup for auth-off, missing/empty owner file, bad owner/CSRF/signing-key ownership/mode/size or invalid public origin. Valid JWT but non-owner `sub` → fixed 403.

- [ ] **Step 2: Write RED Origin/CSRF matrix**

Exact one Origin only, no Referer fallback. CSRF HMAC bound to verified subject with 15-minute max lifetime; missing/duplicate/tampered/expired/wrong-sub fails fixed 403.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_panel_auth.py tests/test_policy_panel_security.py tests/test_installer_layout.py
```

- [ ] **Step 4: Implement settings/security and installer bootstrap**

Installer explicitly enables Policy Manager and creates preserved owner file, 32-byte CSRF secret and 32-byte Hub signing seed with exact ownership/modes. Normal upgrade never rotates/replaces them.

- [ ] **Step 5: Run GREEN + M5A auth regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_panel_auth.py tests/test_policy_panel_security.py tests/test_installer_layout.py tests/test_panel_integration.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/panel/auth.py hub/sentinel_bs_hub/panel/policy_security.py hub/sentinel_bs_hub/main.py hub/sentinel_bs_hub/app.py tools/install.py tests/test_panel_auth.py tests/test_policy_panel_security.py tests/test_installer_layout.py
sudo git -c safe.directory=$PWD commit -m 'feat: gate policy manager to verified owners'
```

---

### Task 12: Policy Manager routes, view models and production UX

**Files:**
- Create: `hub/sentinel_bs_hub/panel/policy_views.py`
- Modify: `hub/sentinel_bs_hub/panel/routes.py`
- Modify: `hub/sentinel_bs_hub/panel/templates/host_detail.html`
- Create: `hub/sentinel_bs_hub/panel/templates/policy.html`
- Create: `hub/sentinel_bs_hub/panel/templates/partials/policy_editor.html`
- Create: `hub/sentinel_bs_hub/panel/templates/partials/policy_review.html`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.css`
- Modify: `hub/sentinel_bs_hub/panel/static/panel.js`
- Test: `tests/test_policy_panel_routes.py`
- Test: `tests/test_panel_templates.py`

**Interfaces:**
- Domains: Commands, Paths, Services, Capabilities, Limits.
- States: loading, empty, read-only, dirty, review, applying, applied, conflict, unknown, error.
- Trusted display uses `Policy version <digest-prefix>`; runtime Config rev remains separate telemetry.

- [ ] **Step 1: Write RED route/security/template tests**

Assert old/legacy host shows read-only reason, owner host shows editor, hostile values are escaped, no `|safe`, no CDN, no browser `confirm()`, no mutation route exists in mode off, and POST without Origin/CSRF/owner fails.

- [ ] **Step 2: Write RED UX-state tests**

Review shows exact semantic diff + risk; expansion requires confirmation; high risk danger framing starts focus on Cancel; conflict keeps draft and disables Apply; `unknown` never displays Applied.

- [ ] **Step 3: Run RED**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_panel_routes.py tests/test_panel_templates.py
```

- [ ] **Step 4: Implement compact Jinja/HTMX UI per UX contract**

No SPA framework. Server remains authoritative for validation/diff/risk. Client JS only manages local draft ergonomics, navigation dirty guard, modal focus and accessible announcements.

- [ ] **Step 5: Run GREEN + full panel regression**

```bash
sudo .venv/bin/python -m pytest -q tests/test_policy_panel_routes.py tests/test_panel_templates.py tests/test_panel_routes.py tests/test_panel_views.py tests/test_panel_integration.py
```

- [ ] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add hub/sentinel_bs_hub/panel tests/test_policy_panel_routes.py tests/test_panel_templates.py
sudo git -c safe.directory=$PWD commit -m 'feat: add owner policy manager ux'
```

---

### Task 13: End-to-end compatibility and exact MCP boundary

**Files:**
- Create: `tests/test_m5b_policy_manager_integration.py`
- Modify: `tests/test_m3a_mcp_integration.py` only if shared fixture extraction is useful.
- Modify: `tests/test_mcp_server.py` only to add immutable exact-set assertion if missing.

**Interfaces:**
- Full in-process Hub + root helper + Agent + browser-control path.
- Same MCP connection remains usable before/after policy hot apply.

- [x] **Step 1: Write E2E test**

Flow: enroll/bind root trust → connect Agent → assert 10 MCP tools → execute allowed read-only command → root-attest state → review restrictive policy → signed apply → local helper success → fresh root attestation → authoritative applied → same host_id/session remains → exact 10 tools → removed permission now denied.

- [x] **Step 2: Add compromised-Agent negative E2E**

Fake Agent forges `helper_success` and/or policy document; without matching root attestation Hub must not mark applied or sign from forged baseline.

- [x] **Step 3: Run focused E2E**

```bash
sudo .venv/bin/python -m pytest -q tests/test_m5b_policy_manager_integration.py tests/test_m3a_mcp_integration.py tests/test_mcp_server.py
```

- [x] **Step 4: Run full Python 3.12 suite**

```bash
sudo ./RUN_TESTS.sh
sudo .venv/bin/python -m pip check
sudo .venv/bin/python -m compileall -q shared hub agent tools
sudo git -c safe.directory=$PWD diff --check
```

- [x] **Step 5: Run fresh Python 3.13 suite**

```bash
sudo .venv313/bin/python -m pytest -q
sudo .venv313/bin/python -m pip check
sudo .venv313/bin/python -m compileall -q shared hub agent tools
```

- [x] **Step 6: Commit**

```bash
sudo git -c safe.directory=$PWD add tests/test_m5b_policy_manager_integration.py tests/test_m3a_mcp_integration.py tests/test_mcp_server.py
sudo git -c safe.directory=$PWD commit -m 'test: verify policy manager end to end'
```

---

### Task 14: Independent review, deterministic release and controlled rollout

**Files:**
- Modify: `docs/HANDOFF.md`
- Modify: this plan checkboxes.
- No source changes after final review unless findings are fixed via a new RED→GREEN cycle.

**Interfaces:**
- Uses existing deterministic release builder and rollback workflow.

- [ ] **Step 1: Static/security gate**

Verify no secrets/raw policy/signature reason in logs, no public policy MCP tool, no CDN/`|safe`, exact owner/origin/CSRF gating, exact 10 MCP tools, no TODO/placeholders, `git diff --check` clean.

- [ ] **Step 2: Independent whole-branch Codex review**

Review `origin/main...HEAD` against architecture + UX specs. Require `BLOCKER / IMPORTANT / MINOR`; fix every BLOCKER/IMPORTANT with TDD and rerun 3.12/3.13.

- [ ] **Step 3: Deterministic release x2**

Build twice from exact clean release-candidate SHA using the known validated portable CPython 3.12 runtime. Require archive and manifest byte-for-byte identity and fresh manifest verification.

- [ ] **Step 4: Offline install/startup smoke**

Install Hub + Agent into fresh temp roots with `PYTHONDONTWRITEBYTECODE=1`; verify manifest, Hub `/healthz`, read-only panel, Policy Manager disabled-by-default path, and exact 10 MCP tools.

- [ ] **Step 5: Private-first trust migration**

Backup CT103 and selected pilot host config/trust/current release. Deploy Hub/shared support first with Policy Manager mutations disabled. Verify old Agents remain online and MCP unchanged. Upgrade one pilot Agent/helper and perform **attestation-only** acceptance before enabling any mutation.

- [ ] **Step 6: Pilot restrictive mutation**

Use one harmless reversible restrictive change with exact backup and rollback (for example reduce a non-critical numeric limit by one unit). Acceptance: no Agent restart, no WebSocket reconnect, same host_id, same MCP 10-tool surface, helper_success is not enough, final UI `Applied` appears only after matching fresh root attestation.

- [ ] **Step 7: Rollback drill**

Restore exact backed-up pilot policy through the reviewed/signed path or controlled root rollback as appropriate, then verify attested digest, service health and MCP continuity. Do not rely on blind replay.

- [ ] **Step 8: Fleet rollout and owner UI enable**

Migrate remaining current hosts one at a time with attestation-only gate first. Enable browser mutations only after all trust bindings and Hub owner settings are verified. No tuner/unrelated BlackServ devices are touched.

- [ ] **Step 9: Publish milestone**

Update HANDOFF with exact test counts, review findings, release hashes, backups, trust bindings, pilot evidence, rollback evidence and live SHA. Push feature branch, then fast-forward `main` only if remote main is unchanged and every gate is GREEN.
