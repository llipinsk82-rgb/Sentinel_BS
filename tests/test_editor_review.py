import re
from dataclasses import replace
from html.parser import HTMLParser
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from sentinel_bs_hub.audit import AuditLog
from sentinel_bs_hub.fleet_config import FleetConfigService, compile_config
from sentinel_bs_hub.models import HostRecord
from sentinel_bs_hub.panel.editor_review import (
    complete_windows_draft, editor_token, verify_editor_token, full_config_overrides,
)
from sentinel_bs_hub.panel.config_editor import ConfigEditorError, render_annotated_config
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.policy_views import PolicyApplyView
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_hub.storage import SQLiteStorage
from sentinel_bs_shared.protocol import WindowsManagedRuntimeConfigV1, WindowsRuntimeConfigV1
from sentinel_bs_shared.windows_config import (
    parse_windows_config_yaml, render_windows_config_yaml, windows_config_digest,
)
from test_policy_panel_routes import HOST_ID, _Backend, _Jobs, _Registry, _SubjectMiddleware, _csrf

ORIGIN = {"Origin": "https://hub.example"}


class Inputs(HTMLParser):
    def __init__(self, text):
        super().__init__()
        self.fields = {}
        self.feed(text)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if tag == "input" and attrs.get("type") == "hidden" and attrs.get("name"):
            self.fields[attrs["name"]] = attrs.get("value", "")


def make_app(tmp_path, *, windows=True, typed=True):
    storage = SQLiteStorage(tmp_path / "unified.db")
    storage.initialize()
    storage.create_host(HostRecord(HOST_ID, "test.invalid", None, "test", "hash"))
    audit = AuditLog(storage)
    audit.initialize()
    backend = _Backend()
    hosts = _Registry().public_hosts()
    hosts[0]["telemetry"] = {"os_name": "Windows" if windows else "Linux"}
    fleet = FleetConfigService(storage)
    security = PolicyManagerSecuritySettings(
        "enabled", "https://hub.example", frozenset({"owner-sub"}), b"c" * 32, None,
    )

    class Sessions:
        writes = 0
        def supports(self, host_id, feature):
            return feature in {"runtime_config_read_v1", "runtime_config_save_v1", "windows_runtime_config_v1"} or (
                typed and feature in {"windows_managed_config_v1", "host_admin_v1"})
        def update(self, raw):
            self.raw = raw
            backend.snapshot_value = replace(
                backend.snapshot_value, config=WindowsRuntimeConfigV1(yaml_text=raw, writable=True),
                config_digest=windows_config_digest(raw), config_revision=7 + self.writes,
                runtime_config_unattested=True, editable=True, policy=None,
            )
        async def request_runtime_config(self, host_id):
            config = WindowsManagedRuntimeConfigV1(config=parse_windows_config_yaml(self.raw), writable=True) if typed else WindowsRuntimeConfigV1(yaml_text=self.raw, writable=True)
            return SimpleNamespace(config=config, observed_config_digest=windows_config_digest(self.raw), runtime_config_revision=7 + self.writes)
        async def save_runtime_config(self, host_id, *, expected_config_digest, config):
            assert expected_config_digest == windows_config_digest(self.raw)
            self.writes += 1
            self.update(render_windows_config_yaml(config.config) if isinstance(config, WindowsManagedRuntimeConfigV1) else config.yaml_text)
            return SimpleNamespace(status="saved", observed_config_digest=windows_config_digest(self.raw))

    sessions = Sessions()
    if windows:
        current = compile_config("admin", "windows")
        current = current.model_copy(update={
            "allowed_commands": current.allowed_commands + ("whoami-custom.exe",),
            "limits": current.limits.model_copy(update={"max_timeout_seconds": 14400}),
        })
        # Round trip through the schema to preserve canonical order.
        sessions.update(render_windows_config_yaml(parse_windows_config_yaml(render_windows_config_yaml(current))))
        backend.service = SimpleNamespace(sessions=sessions)
        fleet.sessions = sessions
    app = build_panel_app(registry=SimpleNamespace(public_hosts=lambda: hosts), jobs=_Jobs(),
        audit=audit, storage=storage, policy_security=security,
        policy_backend=backend, fleet_config_service=fleet if windows else None)
    return TestClient(_SubjectMiddleware(app, "owner-sub")), backend, fleet, sessions


def runtime_review(client, backend, raw, profile="current"):
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    return client.post(f"/hosts/{HOST_ID}/config/runtime/review", headers=ORIGIN, data={
        "csrf_token": _csrf(page.text), "expected_config_digest": backend.snapshot_value.config_digest,
        "desired_config_yaml": raw, "editor_profile": profile, "editor_mode": "unified",
    })


def confirm(client, fields):
    return client.post(f"/hosts/{HOST_ID}/config/runtime/confirm", headers=ORIGIN, data=fields)


def test_review_token_binds_fields_and_expires():
    secret = b"x" * 32
    bound = ["runtime", "actor", "host", "old", "new", "admin", 1]
    token = editor_token(secret, bound, now=100)
    assert verify_editor_token(secret, token, bound, now=100)
    assert not verify_editor_token(secret, token, bound[:-1] + [2], now=100)
    assert not verify_editor_token(secret, token, bound, now=701)


def test_partial_windows_draft_cannot_silently_drop_sections():
    raw = render_windows_config_yaml(compile_config("admin", "windows"))
    with pytest.raises(ConfigEditorError, match="Full YAML"):
        complete_windows_draft("allowed_commands: [hostname.exe]", raw)


def test_single_windows_editor_preserves_current_config_when_assigning_profile(tmp_path):
    client, backend, fleet, sessions = make_app(tmp_path)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert page.status_code == 200
    assert page.text.count('name="desired_config_yaml"') == 1
    assert 'name="overrides_yaml"' not in page.text
    assert 'value="admin"' in page.text and 'value="proxmox-admin"' not in page.text
    original = sessions.raw
    review = runtime_review(client, backend, original, "admin")
    assert review.status_code == 200
    assert "Review configuration changes" in review.text and "No semantic YAML changes" in review.text
    assert sessions.writes == 0 and fleet.get_state(HOST_ID).profile is None
    fields = Inputs(review.text).fields
    tampered = dict(fields, desired_config_yaml=original.replace("14400", "999"))
    assert confirm(client, tampered).status_code == 409
    assert sessions.writes == 0 and fleet.get_state(HOST_ID).profile is None
    response = confirm(client, fields)
    assert response.status_code == 200
    assert "Applied and verified" in response.text
    assert sessions.writes == 0 and sessions.raw == original
    state = fleet.get_state(HOST_ID)
    assert state.profile == "routine-admin" and state.status == "in_sync"
    assert state.desired_config == parse_windows_config_yaml(original)
    assert state.desired_revision == state.effective_revision


def test_runtime_diff_apply_and_conflict(tmp_path):
    client, backend, fleet, sessions = make_app(tmp_path)
    raw = sessions.raw.replace("14400", "900")
    review = runtime_review(client, backend, raw, "admin")
    assert review.status_code == 200 and "max_timeout_seconds" in review.text
    assert sessions.writes == 0
    fields = Inputs(review.text).fields
    response = confirm(client, fields)
    assert response.status_code == 200 and "Applied and verified" in response.text
    assert sessions.writes == 1
    assert fleet.get_state(HOST_ID).desired_config.limits.max_timeout_seconds == 900
    assert fleet.get_state(HOST_ID).status == "in_sync"
    assert confirm(client, fields).status_code == 409
    assert sessions.writes == 1


def test_stale_and_partial_review_fail_before_write(tmp_path):
    client, backend, fleet, sessions = make_app(tmp_path)
    review = runtime_review(client, backend, "allowed_commands: [hostname.exe]")
    assert review.status_code == 422 and "Full YAML" in review.text
    review = runtime_review(client, backend, sessions.raw.replace("14400", "900"), "admin")
    assert review.status_code == 200
    sessions.update(sessions.raw.replace("14400", "800"))
    assert confirm(client, Inputs(review.text).fields).status_code == 409
    assert sessions.writes == 0 and fleet.get_state(HOST_ID).profile is None


def test_legacy_runtime_can_review_but_cannot_assign_managed_profile(tmp_path):
    client, backend, fleet, sessions = make_app(tmp_path, typed=False)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert 'value="admin"' not in page.text
    assert "compatible agent" in page.text
    raw = sessions.raw.replace("14400", "900")
    assert runtime_review(client, backend, raw, "admin").status_code == 409
    review = runtime_review(client, backend, raw)
    assert review.status_code == 200
    assert confirm(client, Inputs(review.text).fields).status_code == 200
    assert sessions.writes == 1 and fleet.get_state(HOST_ID).profile is None


def test_linux_signed_review_opens_modal_and_confirms_existing_policy(tmp_path):
    client, backend, _, _ = make_app(tmp_path, windows=False)
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    review = client.post(f"/policy/{HOST_ID}/review", headers=ORIGIN, data={
        "csrf_token": _csrf(page.text), "expected_config_digest": backend.snapshot_value.config_digest,
        "desired_config_yaml": render_annotated_config(backend.snapshot_value.config),
        "editor_profile": "current", "editor_mode": "unified",
    })
    assert review.status_code == 200
    assert "Review configuration changes" in review.text and "Confirm &amp; Apply" in review.text
    assert not backend.apply_calls
    fields = Inputs(review.text).fields
    bad = client.post(f"/policy/{HOST_ID}/apply", headers=ORIGIN, data=dict(fields, editor_token="bad"))
    assert bad.status_code == 409 and not backend.apply_calls
    backend.apply_value = PolicyApplyView(status="applied", observed_config_digest=backend.review_value.desired_config_digest)
    result = client.post(f"/policy/{HOST_ID}/apply", headers=ORIGIN, data=fields)
    assert result.status_code == 200 and "Configuration result" in result.text
    assert len(backend.apply_calls) == 1

def test_two_profiles_platform_specific_and_legacy_unchanged():
    from sentinel_bs_hub.panel.editor_review import editor_profile_templates, editor_profile_key
    from sentinel_bs_hub.fleet_config import compile_config
    for platform, proxmox in [("windows", False), ("linux", False), ("linux", True)]:
        assert [x["name"] for x in editor_profile_templates(platform, proxmox=proxmox)] == ["admin", "superadmin"]
        admin = compile_config(editor_profile_key("admin", platform, proxmox=proxmox), platform)
        elevated = compile_config(editor_profile_key("superadmin", platform, proxmox=proxmox), platform)
        assert admin != elevated
        def names(config):
            return {r if isinstance(r, str) else r.command for r in config.allowed_commands}
        assert not names(admin) & {"bash", "sudo", "powershell.exe", "cmd.exe"}
        assert names(elevated) & {"bash", "powershell.exe"}
        assert admin.features.lifecycle_update
        if proxmox:
            assert {"pct", "qm"} <= names(admin)
            assert all(r.allowed_subcommands for r in admin.allowed_commands if r.command in ("pct", "qm"))
        assert compile_config("custom", platform, full_config_overrides(elevated)) == elevated
    assert compile_config("admin", "windows") == compile_config("super-admin", "windows")
    assert compile_config("admin", "linux") == compile_config("super-admin", "linux")


def test_custom_records_exact_current_config_and_legacy_profile_survives(tmp_path):
    client, backend, fleet, sessions = make_app(tmp_path)
    original = sessions.raw
    current = parse_windows_config_yaml(original)
    old = fleet.assign(HOST_ID, "admin", "windows", full_config_overrides(current))
    # Existing assignments are not recompiled or changed on read.
    assert fleet.get_state(HOST_ID).desired_digest == old.desired_digest
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert page.text.count('value="custom"') == 1
    assert 'value="admin"' in page.text and 'value="superadmin"' in page.text
    assert 'value="super-admin"' not in page.text
    # Old current requests preserve the recorded legacy profile through review.
    review = runtime_review(client, backend, original, "current")
    assert review.status_code == 200
    assert confirm(client, Inputs(review.text).fields).status_code == 200
    assert fleet.get_state(HOST_ID).profile == "admin"
    review = runtime_review(client, backend, original, "custom")
    assert review.status_code == 200 and sessions.writes == 0
    result = confirm(client, Inputs(review.text).fields)
    assert result.status_code == 200 and "Applied and verified" in result.text
    state = fleet.get_state(HOST_ID)
    assert state.profile == "custom" and state.status == "in_sync"
    assert state.desired_config == current and state.desired_revision == old.desired_revision
    assert sessions.writes == 0


def test_admin_upgrade_linux_real_policy():
    from sentinel_bs_agent.config import ConfigManager
    from sentinel_bs_agent.policy import PolicyDenied
    from sentinel_bs_hub.panel.editor_review import editor_config, render_editor_config
    from sentinel_bs_hub.panel.config_editor import parse_config_yaml
    import pytest

    admin = editor_config("linux", False)
    data = admin.model_dump(mode="json")
    data["agent"]["label"] = "keep-me"
    data["allowed_commands"].append("custom-tool")
    data["services"]["local"] = {"unit": "local.service", "actions": ["status"]}
    current = type(admin).model_validate(data)
    elevated = editor_config("linux", True, current)
    assert parse_config_yaml(render_editor_config(elevated)) == elevated
    assert elevated.agent == current.agent
    assert {r.command for r in current.allowed_commands} <= {r.command for r in elevated.allowed_commands}
    assert set(current.services) <= set(elevated.services)
    assert {p.path for p in current.file_ops.paths} <= {p.path for p in elevated.file_ops.paths}
    label, caps, policy = ConfigManager._validate_managed(elevated)
    assert label == "keep-me" and {"git", "script_run"} <= set(caps)
    assert policy.resolve_exec_rule(["sudo", "-n", "id"]).privileged
    assert policy.resolve_exec_rule(["bash", "-c", "id"]).privileged
    policy.authorize_script("python3")
    assert policy.resolve_service("local", "status") == "local.service"
    reduced = editor_config("linux", False, elevated)
    assert reduced.agent == current.agent
    with pytest.raises(PolicyDenied):
        ConfigManager._validate_managed(reduced)[2].authorize_exec(["sudo", "-n", "id"])


def test_windows_superadmin_preserves_pinned_executable_without_duplicate_alias():
    from sentinel_bs_hub.panel.editor_review import editor_config
    pinned = r"C:\Program Files\Git\cmd\git.exe"
    base = editor_config("windows", False)
    current = base.model_copy(update={"allowed_commands": (pinned,)})
    elevated = editor_config("windows", True, current)
    assert pinned in elevated.allowed_commands
    assert "git.exe" not in elevated.allowed_commands
    assert elevated.features.git
    assert editor_config("windows", True, elevated) == elevated


def test_windows_editor_round_trip_and_drift(tmp_path):
    from sentinel_bs_hub.panel.editor_review import editor_config
    client, backend, fleet, sessions = make_app(tmp_path)
    original = parse_windows_config_yaml(sessions.raw)
    elevated = editor_config("windows", True, original)
    assert elevated.limits == original.limits
    assert "whoami-custom.exe" in elevated.allowed_commands
    for name, config in [("superadmin", elevated), ("admin", editor_config("windows", False, elevated))]:
        review = runtime_review(client, backend, render_windows_config_yaml(config), name)
        assert review.status_code == 200
        result = confirm(client, Inputs(review.text).fields)
        assert "Applied and verified" in result.text
        state = fleet.get_state(HOST_ID)
        assert state.desired_config == config and state.status == "in_sync"
        page = client.get(f"/hosts/{HOST_ID}/config/edit")
        assert re.search(rf'<option value="{name}"[^>]* selected>', page.text)
        view = client.get(f"/hosts/{HOST_ID}/config")
        if name == "superadmin":
            assert "Configured command rules" in view.text
            assert "validated local path to a native executable" in view.text
        else:
            assert "Available commands" in view.text
            assert "validated local path to a native executable" not in view.text
    sessions.update(render_windows_config_yaml(original))
    page = client.get(f"/hosts/{HOST_ID}/config/edit")
    assert not re.search(r'<option value="(?:admin|superadmin)"[^>]* selected>', page.text)
    view = client.get(f"/hosts/{HOST_ID}/config")
    assert "<h2>Custom" in view.text and "drifted" in view.text


def test_opt_in_changes_risk_and_preserves_legacy_digest():
    from sentinel_bs_hub.policy_control import classify_config_risk, semantic_config_diff
    from sentinel_bs_shared.policy_control import sha256_digest
    from sentinel_bs_hub.panel.config_editor import parse_config_yaml
    old = compile_config("super-admin", "linux")
    assert sha256_digest(old) == "a6d4efe4cba2d7ea4bc2d2be6984fb17bf09f8331426eceac975306205d96b80"
    changed = old.model_copy(update={"features": old.features.model_copy(update={"host_admin_v1": True})})
    assert sha256_digest(old) != sha256_digest(changed)
    assert classify_config_risk(old, changed) == "high_risk"
    assert any(row.key == "host_admin_v1" for row in semantic_config_diff(old, changed))
    assert parse_config_yaml(render_annotated_config(changed)) == changed


def test_host_scope_cannot_implicitly_enable_disabled_apis():
    from sentinel_bs_agent.config import ConfigManager
    from sentinel_bs_agent.policy import PolicyDenied
    from sentinel_bs_hub.panel.editor_review import editor_config
    elevated = editor_config("linux", True)
    policy = ConfigManager._validate_managed(elevated)[2]
    assert policy.resolve_exec_rule(["lsmem"]).privileged
    assert policy.resolve_service("example@1.service", "reload") == "example@1.service"
    for invalid in ["--help", "*", "a/b", "../foo"]:
        with pytest.raises(PolicyDenied):
            policy.resolve_service(invalid, "start")
    for feature, check in [
        ("exec", lambda p: p.authorize_exec(["id"])),
        ("script_run", lambda p: p.authorize_script("bash")),
        ("services", lambda p: p.resolve_service("cron", "status")),
    ]:
        with pytest.raises(PolicyDenied):
            check(replace(policy, capabilities=policy.capabilities - {feature}))


@pytest.mark.parametrize(("platform", "proxmox"), [
    ("linux", False), ("linux", True), ("windows", False),
])
def test_editor_retains_existing_ota_choice(platform, proxmox):
    from sentinel_bs_hub.panel.editor_review import editor_config

    clean = editor_config(platform, True, proxmox=proxmox)
    assert clean.features.host_admin_v1
    for state in (False, True):
        current = clean.model_copy(update={
            "features": clean.features.model_copy(update={"lifecycle_update": state})
        })
        for elevated in (False, True):
            config = editor_config(platform, elevated, current, proxmox=proxmox)
            assert config.features.lifecycle_update == state


@pytest.mark.parametrize("proxmox", [False, True])
def test_generated_linux_superadmin_uses_bare_names(tmp_path, proxmox):
    from sentinel_bs_agent.config import ConfigManager
    from sentinel_bs_agent.policy import PolicyDenied
    from sentinel_bs_hub.panel.editor_review import editor_config, render_editor_config

    path = tmp_path / "config.yaml"
    current = editor_config("linux", False, proxmox=proxmox)
    data = current.model_dump(mode="json")
    data["allowed_commands"] = [
        {"command": "hostname", "allowed_subcommands": ["--version"]},
    ]
    current = type(current).model_validate(data)
    elevated = editor_config("linux", True, current, proxmox=proxmox)
    path.write_text(render_editor_config(elevated))
    active = ConfigManager(path).load()
    assert active.policy.resolve_exec_rule(["hostname"]).privileged
    assert active.policy.resolve_exec_rule(["tmux", "-V"]).privileged
    with pytest.raises(PolicyDenied, match="command path denied"):
        active.policy.resolve_exec_rule(["/usr/bin/tmux", "-V"])
    stored = {r.command: r for r in elevated.allowed_commands}
    assert stored["hostname"].allowed_subcommands == ("--version",)
    assert ConfigManager(path).load().capabilities_hash == active.capabilities_hash

    path.write_text(render_editor_config(editor_config("linux", False, elevated, proxmox=proxmox)))
    reduced = ConfigManager(path).load()
    assert "host_admin_v1" not in reduced.capabilities
    with pytest.raises(PolicyDenied, match="command denied"):
        reduced.policy.resolve_exec_rule(["tmux", "-V"])


def test_windows_superadmin_preserves_structured_command_overrides():
    from sentinel_bs_hub.panel.editor_review import editor_config

    current = editor_config("windows", False)
    data = current.model_dump(mode="json")
    data["allowed_commands"] = [
        {"command": "HOSTNAME", "allowed_argv": [[]]},
        {"command": r"C:\Program Files\Git\cmd\git.exe", "allowed_argv": [["--version"]]},
    ]
    current = type(current).model_validate(data)
    elevated = editor_config("windows", True, current)
    for rule in current.allowed_commands:
        assert rule in elevated.allowed_commands
    assert "hostname.exe" not in elevated.allowed_commands
    assert "git.exe" not in elevated.allowed_commands
