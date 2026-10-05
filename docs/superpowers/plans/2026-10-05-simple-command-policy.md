# Simple Command Policy Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make human-facing `allowed_commands` use simple token-prefix strings where `sudo` means full root and `sudo cp` means only the `sudo cp ...` prefix, while preserving legacy structured rules and all existing Policy safety guarantees.

**Architecture:** Keep the signed `CommandRuleV1` wire shape for backward compatibility, but teach it to normalize simple shell-token strings into the existing `command / allowed_subcommands / privileged` representation. Runtime authorization compares parsed argv token prefixes, Hub risk/diff logic compares the same effective prefixes, and YAML rendering emits compact strings only when that is semantically lossless. Existing legacy privileged rules such as `{command: pct, ..., privileged: true}` remain valid and retain their old caller syntax until deliberately migrated.

**Tech Stack:** Python 3.12/3.13, Pydantic v2, PyYAML, `shlex`, pytest/pytest-asyncio.

**Spec:** `docs/superpowers/specs/2026-10-05-private-sentinelbs-simplification-design.md`

## Global Constraints

- `- sudo` means unrestricted sudo/full root by explicit owner choice.
- `- sudo cp` permits only invocations beginning with tokens `sudo cp`.
- Matching is token-prefix matching, never raw string-prefix matching.
- Narrow rules cannot gain shell-control semantics through `&&`, `;`, pipes, substitutions, or quoting tricks.
- Legacy structured `command / allowed_subcommands / privileged` rules remain readable during migration.
- Existing hosts must not become more permissive merely because a config is re-rendered.
- Explicit legacy feature values remain authoritative; inferred defaults fill only missing values.
- Policy review/apply, digest/CAS, audit, reconciliation, rollback, owner/Origin/CSRF and root attestation stay intact.
- No production Policy apply or fleet rollout is part of this plan.

## Review Focus

- Quoted/escaped arguments in simple rules must round-trip to the same argv prefix; Task 1 pins this with `shlex` tests.
- Overlapping broad/narrow rules such as `sudo` plus `sudo cp` must authorize deterministically without changing privilege routing; Task 2 pins longest-prefix resolution.
- Legacy privileged rules such as `pct status` must still accept `["pct","status"]` and must not silently become `["sudo","pct","status"]`; Tasks 1–3 pin this.
- An explicit legacy `features.exec: false` beside command rules must remain false; Task 1 pins missing-only feature inference.
- Shell metacharacters supplied as argv elements must remain plain arguments and never create a second process; Task 2 pins executor behavior.

---

### Task 1: Normalize simple command strings and implicit defaults in the shared model

**Files:**
- Modify: `shared/sentinel_bs_shared/policy_control.py`
- Test: `tests/test_policy_control_models.py`

**Interfaces:**
- Produces: `CommandRuleV1.argv_prefixes() -> tuple[tuple[str, ...], ...]`.
- Produces: simple-string normalization accepted by `CommandRuleV1.model_validate()`.
- Produces: missing-only inferred feature values in `PolicyDocumentV1/AgentConfigV1`: `exec` from command rules, `files` from file paths, `services` from service rules, `heartbeat=True`; `script_run/git/lifecycle_update` remain false unless explicit.
- Preserves: the existing serialized fields `command`, `allowed_subcommands`, `privileged` for signed/canonical documents.

- [ ] **Step 1: Write failing command-string model tests**

Add `test_simple_command_strings_normalize_to_effective_argv_prefixes`, `test_command_prefixes_preserve_quoted_argument_boundaries`, and `test_duplicate_effective_command_prefix_is_rejected`. Assert:

```python
config = AgentConfigV1.model_validate({
    "allowed_commands": [
        "hostname",
        "git status",
        "sudo cp",
        "sudo systemctl restart nginx",
        "sudo",
    ]
})

assert config.allowed_commands[0].argv_prefixes() == (("git", "status"),)  # select by command/name, not list index in final test
assert ("sudo", "cp") in {p for r in config.allowed_commands for p in r.argv_prefixes()}
assert ("sudo", "systemctl", "restart", "nginx") in {p for r in config.allowed_commands for p in r.argv_prefixes()}
assert ("sudo",) in {p for r in config.allowed_commands for p in r.argv_prefixes()}
assert next(r for r in config.allowed_commands if r.argv_prefixes() == (("sudo",),)).privileged is True
```

Also assert `shlex` round-trip for a quoted argument, invalid/unbalanced quoting raises `ValidationError`, exact duplicate effective prefixes are rejected, while distinct prefixes sharing the same command are accepted.

- [ ] **Step 2: Run the focused tests and verify RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest tests/test_policy_control_models.py -q
```

Expected: new tests fail because multi-token strings are currently treated as one command and duplicate command names are rejected.

- [ ] **Step 3: Implement simple-string normalization and `argv_prefixes()`**

In `CommandRuleV1.accept_simple_string` parse the string with `shlex.split`.

Exact semantics:

- non-`sudo` string: first token becomes `command`; remaining tokens become one allowed-prefix suffix encoded with `shlex.join`; `privileged=False`;
- `sudo` string: `command="sudo"`; remaining tokens become one suffix; `privileged=True`;
- bare `sudo`: `command="sudo"`, `allowed_subcommands=None`, `privileged=True`;
- legacy dict input remains unchanged.

Implement `CommandRuleV1.argv_prefixes()` by returning `(command,)` for an unrestricted command or one tuple per `allowed_subcommands` entry after `shlex.split`.

Change list validation to reject duplicate effective argv prefixes, not merely duplicate `command` names, and sort deterministically by effective prefixes/privilege.

- [ ] **Step 4: Write failing inferred-feature tests**

Add `test_managed_config_infers_only_missing_operational_features` and `test_explicit_feature_false_overrides_inference`. Assert:

```python
minimal = AgentConfigV1.model_validate({
    "allowed_commands": ["hostname"],
    "file_ops": {"paths": [{"path": "/opt", "access": "rw"}]},
    "services": {"sentinel-agent": {
        "unit": "sentinel-bs-agent.service",
        "actions": ["status"],
        "privileged": True,
    }},
})
assert minimal.features.exec is True
assert minimal.features.files is True
assert minimal.features.services is True
assert minimal.features.heartbeat is True
assert minimal.features.git is False

explicit_off = AgentConfigV1.model_validate({
    "allowed_commands": ["hostname"],
    "features": {"exec": False, "heartbeat": False},
})
assert explicit_off.features.exec is False
assert explicit_off.features.heartbeat is False
```

- [ ] **Step 5: Run those tests and verify RED**

Run the two new test names directly with `pytest -q`. Expected: missing features currently default false.

- [ ] **Step 6: Implement missing-only feature inference**

Add a `mode="before"` model validator on `PolicyDocumentV1` that inspects the raw document and fills only absent feature keys:

- `exec = bool(allowed_commands)`
- `files = bool(file_ops.paths)`
- `services = bool(services)`
- `heartbeat = True` (implemented as the managed default or equivalent missing-only normalization)
- leave explicit values untouched;
- do not infer `script_run`, `git`, or `lifecycle_update`.

Do not mutate the caller's input object in place.

- [ ] **Step 7: Run shared-model tests GREEN**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest tests/test_policy_control_models.py -q
```

Expected: PASS.

- [ ] **Step 8: Commit**

```bash
git add shared/sentinel_bs_shared/policy_control.py tests/test_policy_control_models.py
git commit -m "feat(policy): add simple command prefix syntax"
```

---

### Task 2: Make Agent runtime authorization use token prefixes

**Files:**
- Modify: `agent/sentinel_bs_agent/config.py`
- Modify: `agent/sentinel_bs_agent/policy.py`
- Test: `tests/test_agent_config.py`
- Test: `tests/test_privileged_policy.py`
- Test: `tests/test_executor.py`
- Test: `tests/test_production_profiles.py`

**Interfaces:**
- Consumes: `CommandRuleV1.argv_prefixes()` from Task 1.
- Produces: `CommandRule.match_length(argv: Iterable[str]) -> int | None`.
- Preserves: `LocalPolicy.resolve_exec_rule(argv) -> CommandRule`, now selecting the most-specific matching prefix.

- [ ] **Step 1: Write failing runtime parsing/authorization tests**

Add `test_simple_sudo_prefix_authorizes_only_matching_argv`, `test_legacy_privileged_rule_keeps_non_sudo_caller_syntax`, and `test_longest_matching_prefix_wins`. Pin all of these behaviors:

```python
# simple sudo rule routes as privileged
allowed_commands:
  - sudo cp

# allowed
["sudo", "cp", "/a", "/b"]
["sudo", "cp", "-a", "/a", "/b"]

# denied
["sudo", "rm", "/a"]
["cp", "/a", "/b"]
```

Add a legacy compatibility case:

```yaml
- command: pct
  allowed_subcommands: [status, list]
  privileged: true
```

must still allow `["pct","status","103"]` and deny `["sudo","pct","status","103"]` unless that simple sudo prefix is separately configured.

- [ ] **Step 2: Run focused tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_agent_config.py tests/test_privileged_policy.py tests/test_production_profiles.py -q
```

Expected: simple multi-token/sudo cases fail under the current second-token matcher.

- [ ] **Step 3: Reuse shared normalization in `ConfigManager`**

For managed-compatible command lists, validate command entries through `CommandRuleV1`/the shared policy model rather than maintaining a second divergent parser.

Keep the existing legacy fallback path for unknown legacy features so `policy_manager_compatible=False` configs remain runnable exactly as today.

Convert each managed `CommandRuleV1` to runtime `CommandRule` without changing its `command / allowed_subcommands / privileged` values.

- [ ] **Step 4: Implement `CommandRule.match_length()` and longest-prefix resolution**

`match_length(argv)` returns the length of the longest `argv_prefixes()` entry that exactly matches the start of argv, else `None`.

`LocalPolicy.resolve_exec_rule()`:

1. validates non-empty argv;
2. gathers matching rules;
3. selects the rule with the longest matching prefix;
4. denies when there is no match.

A path-qualified caller-selected executable remains denied under the existing path rule.

`authorize_script()` remains restricted to an unprivileged one-token interpreter rule; a multi-token or privileged rule never authorizes script execution.

- [ ] **Step 5: Add executor safety tests**

Add `test_simple_sudo_rule_routes_through_privileged_helper` and `test_exec_shell_metacharacters_are_plain_argv`. Add a fake privileged client assertion that `["sudo","cp",...]` is delegated and `["sudo","rm",...]` is denied before delegation.

Add a no-shell test showing argv elements `["sudo","cp","/a","/b","&&","rm","x"]` are a single exec argv; they may make `cp` fail, but they must never execute a second command. Use a temporary fake executable/monkeypatch so the test does not depend on system sudo.

- [ ] **Step 6: Run Agent/runtime tests GREEN**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_agent_config.py   tests/test_privileged_policy.py   tests/test_executor.py   tests/test_agent_runtime.py   tests/test_production_profiles.py -q
```

Expected: PASS.

- [ ] **Step 7: Commit**

```bash
git add agent/sentinel_bs_agent/config.py agent/sentinel_bs_agent/policy.py   tests/test_agent_config.py tests/test_privileged_policy.py tests/test_executor.py   tests/test_production_profiles.py
git commit -m "feat(agent): authorize token-prefix commands"
```

---

### Task 3: Align Hub diff/risk and YAML rendering with effective command prefixes

**Files:**
- Create: `shared/sentinel_bs_shared/config_yaml.py`
- Modify: `hub/sentinel_bs_hub/policy_control.py`
- Modify: `hub/sentinel_bs_hub/panel/config_editor.py`
- Modify: `agent/sentinel_bs_agent/policy_trust.py`
- Test: `tests/test_policy_control_service.py`
- Test: `tests/test_panel_config_editor.py`
- Test: `tests/test_policy_trust.py`

**Interfaces:**
- Produces: `render_command_rule_items(rule: CommandRuleV1) -> tuple[str | dict[str, object], ...]`.
- Produces: `render_minimal_agent_config(config: AgentConfigV1) -> dict[str, object]`.
- Consumes: `CommandRuleV1.argv_prefixes()` from Task 1.

- [ ] **Step 1: Write failing rendering tests**

Add `test_minimal_config_renders_simple_command_strings`, `test_legacy_privileged_rule_renders_structured_without_syntax_change`, and `test_minimal_config_omits_derived_defaults_and_round_trips`. Assert:

- nonprivileged `git status` renders as the string `"git status"`;
- `command="sudo", allowed_subcommands=("cp",), privileged=True` renders as `"sudo cp"`;
- bare privileged `sudo` renders as `"sudo"`;
- legacy privileged `command="pct", allowed_subcommands=("status","list"), privileged=True` stays structured and does **not** silently render as `sudo pct ...`;
- default `limits`, default `security`, empty sections, and inferred feature keys are omitted;
- a render -> parse round trip yields an equal `AgentConfigV1`.

- [ ] **Step 2: Run rendering tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest tests/test_panel_config_editor.py -q
```

Expected: failures because the current renderer emits all sections and structured command examples.

- [ ] **Step 3: Implement shared minimal YAML rendering**

In `config_yaml.py`:

```python
def render_command_rule_items(rule: CommandRuleV1) -> tuple[str | dict[str, object], ...]: ...
def render_minimal_agent_config(config: AgentConfigV1) -> dict[str, object]: ...
```

Rules:

- simple nonprivileged effective prefixes render as shell-joined strings;
- privileged rules whose command is literally `sudo` render as simple `sudo ...` strings;
- legacy privileged rules whose command is not `sudo` remain one structured mapping to preserve caller syntax;
- inferred/default features are omitted when equal to inference;
- explicit feature deviations remain;
- default limits/security and empty optional sections are omitted;
- playbooks and non-empty services/file paths remain.

Update `render_annotated_config()` to dump this compact document without section-banner/comment-example noise.

- [ ] **Step 4: Write failing risk/diff tests**

Add `test_command_prefix_risk_uses_permission_coverage` and `test_command_prefix_diff_uses_human_argv_keys`. Add cases:

- base `sudo cp` -> desired `sudo` = `high_risk`;
- base `sudo` -> desired `sudo cp` = no expansion;
- adding new privileged prefix `sudo systemctl restart nginx` = `high_risk`;
- adding nonprivileged `git status` = `expands_access`;
- semantic diff keys show human prefixes such as `sudo cp`, not raw internal JSON;
- legacy privileged `pct status` remains distinct from `sudo pct status`.

- [ ] **Step 5: Run Hub policy tests RED**

Run the new tests in `tests/test_policy_control_service.py`. Expected: current command-by-name maps cannot represent same-command prefix rules.

- [ ] **Step 6: Implement prefix-based Hub risk/diff**

Build command-permission maps from every `rule.argv_prefixes()` entry.

Coverage rule: a base prefix covers a desired prefix only when the desired argv starts with the base argv and privilege routing is the same. Shortening a privileged prefix is therefore a high-risk expansion.

Use shell-joined effective prefixes as semantic diff keys.

Preserve all non-command risk rules unchanged.

- [ ] **Step 7: Make root Policy apply write the same minimal YAML safely**

Replace the local `allowed_commands` rendering in `policy_trust.py` with `render_minimal_agent_config()`.

Add an apply/write test that reloads the written YAML through `AgentConfigV1` and asserts both model equality and the expected `sha256_digest`. This proves omitted defaults do not change authoritative semantics.

- [ ] **Step 8: Run focused policy/editor/trust tests GREEN**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_policy_control_service.py   tests/test_panel_config_editor.py   tests/test_policy_trust.py   tests/test_policy_apply_root.py -q
```

Expected: PASS.

- [ ] **Step 9: Commit**

```bash
git add shared/sentinel_bs_shared/config_yaml.py   hub/sentinel_bs_hub/policy_control.py   hub/sentinel_bs_hub/panel/config_editor.py   agent/sentinel_bs_agent/policy_trust.py   tests/test_policy_control_service.py tests/test_panel_config_editor.py   tests/test_policy_trust.py
git commit -m "feat(policy): render and review simple command prefixes"
```

---

### Task 4: Prepare repository production profiles for the simple syntax and Agent restart

**Files:**
- Modify: `config/production/proxmox.yaml`
- Modify: `config/production/os1.yaml`
- Modify: `config/production/os2.yaml`
- Modify: `config/production/franek.yaml`
- Modify: `tests/test_production_profiles.py`
- Modify: `tests/test_m6_production_profiles.py`

**Interfaces:**
- Consumes: simple command syntax from Tasks 1–3.
- Produces: source-controlled desired configs only; **does not apply them live**.

- [ ] **Step 1: Write failing desired-profile tests**

Add `test_proxmox_profile_uses_explicit_simple_sudo_prefixes` and `test_all_production_profiles_allow_agent_restart`. For Proxmox require explicit simple sudo prefixes for the currently approved operations, for example:

```text
sudo pct list
sudo pct status
sudo pct start
sudo pct reboot
sudo qm list
sudo qm status
sudo qm start
sudo qm reboot
sudo pvesh get
sudo pvesm status
```

Assert destructive prefixes such as `sudo pct destroy` and `sudo qm destroy` remain denied.

For all four profiles assert `sentinel-agent` service actions include `restart`.

- [ ] **Step 2: Run profile tests RED**

Run:

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_production_profiles.py tests/test_m6_production_profiles.py -q
```

Expected: restart/simple-sudo assertions fail against current source profiles.

- [ ] **Step 3: Migrate source profiles**

Convert only the existing approved Proxmox privileged command scope to simple `sudo ...` prefixes; do **not** introduce bare `sudo`.

Add `restart` to the existing `sentinel-agent` service action list on Proxmox, os1, os2 and Franek.

Do not broaden file paths, git, script_run or lifecycle_update.

Keep currently explicit feature/limit/security blocks in source profiles for this task; compact human rendering is already handled by Task 3, and removing source defaults is not required for runtime behavior.

- [ ] **Step 4: Run profile tests GREEN**

Expected: PASS and existing denial assertions still pass.

- [ ] **Step 5: Commit**

```bash
git add config/production tests/test_production_profiles.py tests/test_m6_production_profiles.py
git commit -m "config: adopt simple production command prefixes"
```

---

### Task 5: Full compatibility verification before any UI work or rollout

**Files:**
- No planned source mutation; fix only regressions caused by Tasks 1–4.

**Interfaces:**
- Produces: verified command-policy baseline consumed by the UI simplification plan.

- [ ] **Step 1: Run command/policy integration suites**

```bash
PYTHONPATH=shared:hub:agent python -m pytest   tests/test_m2_operations_integration.py   tests/test_m3a_mcp_integration.py   tests/test_m5b_policy_manager_integration.py   tests/test_m6_chatgpt_acceptance.py -q
```

Expected: PASS.

- [ ] **Step 2: Run the complete suite under supported interpreters**

Use the repository's existing Python 3.12 and Python 3.13 test environments. For each:

```bash
PYTHONPATH=shared:hub:agent python -m pytest -q
python -m pip check
```

Expected: all tests PASS and `pip check` prints `No broken requirements found.`

- [ ] **Step 3: Run repository integrity checks**

```bash
git diff --check
git status --short
```

Expected: no whitespace errors; only intentional branch changes plus previously-known unrelated drift/backups.

- [ ] **Step 4: Record the gate**

Do not deploy Hub, Agents, or production Policy from this plan. Record exact test counts/SHA in handoff context for the subsequent UI plan.
