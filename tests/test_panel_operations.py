from __future__ import annotations

import re

from fastapi.testclient import TestClient

from sentinel_bs_hub.panel.operations import build_typed_payload
from sentinel_bs_hub.panel.policy_security import PolicyManagerSecuritySettings
from sentinel_bs_hub.panel.policy_views import PolicyPanelSnapshot
from sentinel_bs_hub.panel.routes import build_panel_app
from sentinel_bs_shared.policy_control import AgentConfigV1


class EmptyRegistry:
    def public_hosts(self):
        return [{
            "host_id": "host-alpha",
            "hostname": "alpha.blackserv.eu",
            "label": "Alpha",
            "status": "online",
            "capabilities": ["exec", "files", "git", "script_run", "services"],
            "config_revision": 1,
        }]


class EmptyJobs:
    def list_recent(self, *, host_id=None, limit=50):
        return []


class EmptyAudit:
    def recent(self, *, host_id=None, operation=None, limit=100):
        return []


class RecordingOperations:
    def __init__(self, *, actor="mcp:internal", calls=None, job_status="succeeded"):
        self.actor = actor
        self.calls = [] if calls is None else calls
        self.job_status = job_status

    def with_actor(self, actor):
        return RecordingOperations(actor=actor, calls=self.calls, job_status=self.job_status)

    def hosts_list(self):
        self.calls.append((self.actor, "hosts_list", {}))
        return [{"host_id": "host-alpha", "status": "online"}]

    def host_capabilities(self, host_id):
        self.calls.append((self.actor, "host_capabilities", {"host_id": host_id}))
        return {"host_id": host_id, "capabilities": ["exec"]}

    async def host_exec(self, host_id, argv, **kwargs):
        self.calls.append((self.actor, "host_exec", {"host_id": host_id, "argv": argv, **kwargs}))
        return {
            "job_id": "job-exec",
            "host_id": host_id,
            "operation": "exec",
            "status": self.job_status,
            "actor": self.actor,
            "correlation_id": "corr-exec",
            "stdout": "host.example\n" if self.job_status == "succeeded" else "",
            "stderr": "",
            "truncated": False,
            "duration_ms": 12 if self.job_status == "succeeded" else None,
            "error_code": None,
        }

    async def host_script_run(self, host_id, interpreter, content, **kwargs):
        self.calls.append((self.actor, "host_script_run", {"host_id": host_id, "interpreter": interpreter, "content": content, **kwargs}))
        return {"job_id": "job-script", "status": "succeeded", "actor": self.actor}

    async def host_read(self, host_id, path, **kwargs):
        self.calls.append((self.actor, "host_read", {"host_id": host_id, "path": path, **kwargs}))
        return {"job_id": "job-read", "status": "succeeded", "stdout": "ok", "actor": self.actor}

    async def host_edit(self, host_id, path, operation, content=None, **kwargs):
        payload = {"host_id": host_id, "path": path, "operation": operation, **kwargs}
        if content is not None:
            payload["content"] = content
        self.calls.append((self.actor, "host_edit", payload))
        return {"job_id": "job-edit", "status": "succeeded", "actor": self.actor}

    async def host_service(self, host_id, service, action, **kwargs):
        self.calls.append((self.actor, "host_service", {"host_id": host_id, "service": service, "action": action, **kwargs}))
        return {"job_id": "job-service", "status": "succeeded", "actor": self.actor}

    async def host_git(self, host_id, operation, path, **kwargs):
        self.calls.append((self.actor, "host_git", {"host_id": host_id, "operation": operation, "path": path, **kwargs}))
        return {"job_id": "job-git", "status": "succeeded", "actor": self.actor}

    def job_get(self, job_id):
        self.calls.append((self.actor, "job_get", {"job_id": job_id}))
        return {
            "found": True,
            "job_id": job_id,
            "host_id": "host-alpha",
            "operation": "exec",
            "status": self.job_status,
            "correlation_id": "corr-exec",
            "stdout": "host.example\n" if self.job_status == "succeeded" else "",
            "stderr": "",
            "truncated": False,
            "duration_ms": 12 if self.job_status == "succeeded" else None,
            "error_code": None,
        }

    def audit_recent(self, **kwargs):
        self.calls.append((self.actor, "audit_recent", kwargs))
        return [{"actor": self.actor, "operation": "host_exec"}]




class SnapshotPolicyBackend:
    def __init__(self, config: AgentConfigV1 | None, *, editable: bool = True):
        self.config = config
        self.editable = editable
        self.snapshot_calls = 0

    async def snapshot(self, host_id: str) -> PolicyPanelSnapshot:
        self.snapshot_calls += 1
        config = self.config
        return PolicyPanelSnapshot(
            host_id=host_id,
            display_name="Alpha",
            policy=config.policy_document() if config is not None else None,
            config_digest="a" * 64 if config is not None else None,
            config_revision=1,
            editable=self.editable and config is not None,
            read_only_reason=None if config is not None else "Root-attested policy state is unavailable",
            state="ready" if config is not None else "read_only",
            config=config,
        )


def _policy_backend(*, rw: bool = True, service_actions=("status", "is-active", "restart"), feature_overrides=None) -> SnapshotPolicyBackend:
    paths = [{"path": "/etc", "access": "r"}, {"path": "/var/log", "access": "r"}]
    if rw:
        paths.extend(({"path": "/opt", "access": "rw"}, {"path": "/tmp", "access": "rw"}))
    config = AgentConfigV1.model_validate({
        "file_ops": {"paths": paths},
        "services": {
            "sentinel-agent": {
                "unit": "sentinel-bs-agent.service",
                "actions": list(service_actions),
                "privileged": False,
            }
        },
        "features": {
            **{
                "exec": True,
                "script_run": True,
                "files": True,
                "services": True,
                "git": True,
            },
            **(feature_overrides or {}),
        },
    })
    return SnapshotPolicyBackend(config)


class SubjectMiddleware:
    def __init__(self, app, subject):
        self.app = app
        self.subject = subject

    async def __call__(self, scope, receive, send):
        if scope["type"] == "http":
            scope["sentinel_bs.panel_subject"] = self.subject
        await self.app(scope, receive, send)


def _client(*, subject: str | None, operations=None, owners=("owner-sub",), default_origin: bool = True, registry=None, policy_backend=None):
    policy_security = PolicyManagerSecuritySettings(
        mode="enabled",
        public_origin="https://hub.example",
        owner_subjects=frozenset(owners),
        csrf_secret=b"c" * 32,
        signing_key_file=None,
    )
    app = build_panel_app(
        registry=registry or EmptyRegistry(),
        jobs=EmptyJobs(),
        audit=EmptyAudit(),
        storage=None,
        operations_service=operations,
        policy_security=policy_security,
        policy_backend=policy_backend,
    )
    if subject is not None:
        app = SubjectMiddleware(app, subject)
    return TestClient(app, headers={"Origin": "https://hub.example"} if default_origin else {})


def _csrf(html: str) -> str:

    match = re.search(r'name="csrf_token" value="([^"]+)"', html)
    assert match is not None
    return match.group(1)


def test_operations_is_fail_closed_without_backend_or_authenticated_subject():
    assert _client(subject="owner", operations=None).get("/operations").status_code == 404
    assert _client(subject=None, operations=RecordingOperations()).get("/operations").status_code == 403


def test_operations_page_exposes_exact_daily_tool_matrix_and_csrf():
    response = _client(subject="owner-sub", operations=RecordingOperations()).get("/operations")
    assert response.status_code == 200
    assert _csrf(response.text)
    for tool in (
        "hosts_list", "host_capabilities", "host_read", "host_exec", "host_script_run",
        "host_edit", "host_service", "host_git", "job_get", "audit_recent",
    ):
        assert f'value="{tool}"' in response.text
    assert "CONFIRM" in response.text


def test_operations_mutation_requires_valid_csrf_and_explicit_confirmation():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)
    common = {
        "host_id": "host-alpha",
        "operation": "host_exec",
        "payload_json": '{"argv":["hostname"]}',
    }
    bad_csrf = client.post("/operations/run", data={**common, "csrf_token": "bad", "confirmation": "CONFIRM"})
    assert bad_csrf.status_code == 403
    missing_confirmation = client.post("/operations/run", data={**common, "csrf_token": token})
    assert missing_confirmation.status_code == 400
    assert operations.calls == []


def test_operations_mutation_requires_exact_single_configured_origin():
    common = {
        "host_id": "host-alpha",
        "operation": "host_exec",
        "payload_json": '{"argv":["hostname"]}',
        "confirmation": "CONFIRM",
    }

    for headers in (
        None,
        {"Origin": "https://evil.example"},
        [("Origin", "https://hub.example"), ("Origin", "https://hub.example")],
    ):
        operations = RecordingOperations()
        client = _client(subject="owner-sub", operations=operations, default_origin=False)
        token = _csrf(client.get("/operations").text)
        response = client.request(
            "POST",
            "/operations/run",
            data={**common, "csrf_token": token},
            headers=headers,
        )
        assert response.status_code == 403
        assert operations.calls == []

    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)
    accepted = client.post(
        "/operations/run",
        data={**common, "csrf_token": token},
        headers={"Origin": "https://hub.example"},
    )
    assert accepted.status_code == 200
    assert [call[1] for call in operations.calls] == ["host_exec"]


def test_operations_mutation_requires_owner_but_read_only_operations_do_not():
    operations = RecordingOperations()
    client = _client(subject="reader-sub", operations=operations, policy_backend=_policy_backend())
    token = _csrf(client.get("/operations").text)

    read_only = client.post(
        "/operations/run",
        data={"csrf_token": token, "operation": "hosts_list", "payload_json": "{}"},
    )
    assert read_only.status_code == 200

    service_token = _csrf(client.get("/operations").text)
    service_read = client.post(
        "/operations/run",
        data={
            "csrf_token": service_token,
            "host_id": "host-alpha",
            "operation": "host_service",
            "payload_json": '{"service":"sentinel-agent","action":"is-active"}',
        },
    )
    assert service_read.status_code == 200, service_read.text

    restart_token = _csrf(client.get("/operations").text)
    denied_service = client.post(
        "/operations/run",
        data={
            "csrf_token": restart_token,
            "host_id": "host-alpha",
            "operation": "host_service",
            "payload_json": '{"service":"sentinel-agent","action":"restart"}',
            "confirmation": "CONFIRM",
        },
    )
    assert denied_service.status_code == 403

    git_token = _csrf(client.get("/operations").text)
    git_read = client.post(
        "/operations/run",
        data={
            "csrf_token": git_token,
            "host_id": "host-alpha",
            "operation": "host_git",
            "payload_json": '{"operation":"status","path":"/opt/repo"}',
        },
    )
    assert git_read.status_code == 200, git_read.text

    patch_token = _csrf(client.get("/operations").text)
    denied_patch = client.post(
        "/operations/run",
        data={
            "csrf_token": patch_token,
            "host_id": "host-alpha",
            "operation": "host_git",
            "payload_json": '{"operation":"apply-patch","path":"/opt/repo","patch":"diff"}',
            "confirmation": "CONFIRM",
        },
    )
    assert denied_patch.status_code == 403

    denied = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_exec",
            "payload_json": '{"argv":["hostname"]}',
            "confirmation": "CONFIRM",
        },
    )
    assert denied.status_code == 403
    assert [call[1] for call in operations.calls] == ["hosts_list", "host_service", "host_git"]


def test_operations_typed_exec_builds_same_dispatch_payload_as_advanced_json():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)

    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_exec",
            "payload_mode": "typed",
            "typed_exec_argv": "hostname\n-f",
            "typed_timeout_seconds": "12",
            "typed_operation_key": "typed-exec-1",
            "confirmation": "CONFIRM",
        },
    )

    assert response.status_code == 200, response.text
    assert operations.calls == [
        (
            "panel:owner-sub",
            "host_exec",
            {
                "host_id": "host-alpha",
                "argv": ["hostname", "-f"],
                "timeout_seconds": 12,
                "operation_key": "typed-exec-1",
            },
        )
    ]
    assert 'id="operations-payload-mode-typed"' in response.text
    assert 'id="operations-advanced-json"' in response.text
    assert 'id="operations-operation-key" name="typed_operation_key" value="typed-exec-1"' in response.text


def test_operations_page_issues_retry_safe_operation_key():
    response = _client(subject="owner-sub", operations=RecordingOperations()).get("/operations")
    assert response.status_code == 200
    match = re.search(r'id="operations-operation-key"[^>]*value="(panel-[0-9a-f]{24})"', response.text)
    assert match, response.text


def test_operations_dispatches_with_panel_actor_and_renders_result():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_exec",
            "payload_json": '{"argv":["hostname"],"operation_key":"work-1"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 200
    assert 'id="operations-job"' in response.text
    assert "job-exec" in response.text
    assert "corr-exec" in response.text
    assert "host.example" in response.text
    assert 'data-copy-target="#operation-job-stdout"' in response.text
    assert operations.calls == [
        ("panel:owner-sub", "host_exec", {"host_id": "host-alpha", "argv": ["hostname"], "operation_key": "work-1"})
    ]


def test_operations_job_fragment_polls_pending_then_stops_on_terminal_state():
    running = _client(
        subject="owner-sub", operations=RecordingOperations(job_status="running")
    ).get("/operations/jobs/job-exec")
    assert running.status_code == 200, running.text
    assert 'id="operations-job"' in running.text
    assert 'hx-trigger="every 2s"' in running.text
    assert "corr-exec" in running.text

    finished = _client(subject="owner-sub", operations=RecordingOperations()).get(
        "/operations/jobs/job-exec"
    )
    assert finished.status_code == 200, finished.text
    assert 'hx-trigger="every 2s"' not in finished.text
    assert 'id="operation-job-stdout"' in finished.text
    assert 'data-copy-target="#operation-job-stdout"' in finished.text
    assert "host.example" in finished.text

    denied = _client(subject=None, operations=RecordingOperations()).get(
        "/operations/jobs/job-exec"
    )
    assert denied.status_code == 403


def test_operations_rejects_unknown_operation_and_non_object_payload():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)
    unknown = client.post("/operations/run", data={"csrf_token": token, "operation": "drop_database", "payload_json": "{}"})
    assert unknown.status_code == 400
    bad_payload = client.post("/operations/run", data={"csrf_token": token, "operation": "hosts_list", "payload_json": "[]"})
    assert bad_payload.status_code == 400
    bad_argv = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_exec",
            "payload_json": '{"argv":"hostname"}',
            "confirmation": "CONFIRM",
        },
    )
    assert bad_argv.status_code == 400
    assert operations.calls == []


def test_operations_dispatches_typed_copy_without_content_field():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_edit",
            "payload_json": '{"path":"/tmp/source","operation":"copy","destination":"/tmp/copied","overwrite":false,"operation_key":"copy-1"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 200, response.text
    assert operations.calls == [
        (
            "panel:owner-sub",
            "host_edit",
            {
                "host_id": "host-alpha",
                "path": "/tmp/source",
                "operation": "copy",
                "destination": "/tmp/copied",
                "overwrite": False,
                "operation_key": "copy-1",
            },
        )
    ]


def test_operations_dispatches_delete_with_explicit_recovery_backup():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_edit",
            "payload_json": '{"path":"/tmp/delete-me","operation":"delete","backup_path":"/tmp/recovery/delete-me.bak","operation_key":"delete-1"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 200, response.text
    assert operations.calls == [
        (
            "panel:owner-sub",
            "host_edit",
            {
                "host_id": "host-alpha",
                "path": "/tmp/delete-me",
                "operation": "delete",
                "backup_path": "/tmp/recovery/delete-me.bak",
                "operation_key": "delete-1",
            },
        )
    ]


def test_operations_rejects_move_overwrite_without_recovery_backup():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_edit",
            "payload_json": '{"path":"/tmp/source","operation":"move","destination":"/tmp/existing","overwrite":true}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_operations_dispatches_typed_chmod_and_chown():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())

    cases = [
        ("chmod", '{"path":"/tmp/metadata","operation":"chmod","file_mode":"0600","operation_key":"chmod-1"}'),
        ("chown", '{"path":"/tmp/metadata","operation":"chown","uid":1234,"gid":2345,"operation_key":"chown-1"}'),
    ]
    for _name, payload_json in cases:
        token = _csrf(client.get("/operations").text)
        response = client.post(
            "/operations/run",
            data={
                "csrf_token": token,
                "host_id": "host-alpha",
                "operation": "host_edit",
                "payload_json": payload_json,
                "confirmation": "CONFIRM",
            },
        )
        assert response.status_code == 200, response.text

    assert operations.calls[-2][2] == {
        "host_id": "host-alpha",
        "path": "/tmp/metadata",
        "operation": "chmod",
        "file_mode": "0600",
        "operation_key": "chmod-1",
    }
    assert operations.calls[-1][2] == {
        "host_id": "host-alpha",
        "path": "/tmp/metadata",
        "operation": "chown",
        "uid": 1234,
        "gid": 2345,
        "operation_key": "chown-1",
    }


def test_operations_rejects_unsafe_chmod_and_empty_chown():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    for payload_json in (
        '{"path":"/tmp/metadata","operation":"chmod","file_mode":"4755"}',
        '{"path":"/tmp/metadata","operation":"chown"}',
    ):
        token = _csrf(client.get("/operations").text)
        response = client.post(
            "/operations/run",
            data={
                "csrf_token": token,
                "host_id": "host-alpha",
                "operation": "host_edit",
                "payload_json": payload_json,
                "confirmation": "CONFIRM",
            },
        )
        assert response.status_code == 400
    assert operations.calls == []


def test_operations_dispatches_project_snapshot_as_read_only_host_read():
    operations = RecordingOperations()
    client = _client(subject="reader-sub", operations=operations, policy_backend=_policy_backend())
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_read",
            "payload_json": '{"path":"/opt/project","operation":"project_snapshot","max_depth":4,"max_entries":50}',
        },
    )
    assert response.status_code == 200, response.text
    assert operations.calls == [
        (
            "panel:reader-sub",
            "host_read",
            {
                "host_id": "host-alpha",
                "path": "/opt/project",
                "operation": "project_snapshot",
                "max_depth": 4,
                "max_entries": 50,
            },
        )
    ]


def test_operations_dispatches_inline_upload_and_download():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())

    upload_token = _csrf(client.get("/operations").text)
    upload = client.post(
        "/operations/run",
        data={
            "csrf_token": upload_token,
            "host_id": "host-alpha",
            "operation": "host_edit",
            "payload_json": '{"path":"/tmp/payload.bin","operation":"upload","content_base64":"","sha256":"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855","overwrite":false,"operation_key":"upload-1"}',
            "confirmation": "CONFIRM",
        },
    )
    assert upload.status_code == 200, upload.text

    download_token = _csrf(client.get("/operations").text)
    download = client.post(
        "/operations/run",
        data={
            "csrf_token": download_token,
            "host_id": "host-alpha",
            "operation": "host_read",
            "payload_json": '{"path":"/tmp/payload.bin","operation":"download","max_bytes":4096}',
        },
    )
    assert download.status_code == 200, download.text
    assert [call[1] for call in operations.calls] == ["host_edit", "host_read"]
    assert operations.calls[0][2]["content_base64"] == ""
    assert operations.calls[1][2]["operation"] == "download"


def test_operations_dispatches_git_apply_patch_for_owner():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_git",
            "payload_json": '{"operation":"apply-patch","path":"/opt/repo","patch":"diff --git a/a b/a","operation_key":"patch-1"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 200, response.text
    assert operations.calls[-1][1] == "host_git"
    assert operations.calls[-1][2]["operation"] == "apply-patch"
    assert operations.calls[-1][2]["patch"] == "diff --git a/a b/a"


def test_typed_payload_builder_covers_complete_daily_matrix():
    cases = [
        ("hosts_list", {}, {}),
        ("host_capabilities", {}, {}),
        (
            "host_read",
            {"typed_read_path": ["/var/log"], "typed_read_operation": ["search"], "typed_read_pattern": ["*.log"], "typed_read_max_depth": ["2"]},
            {"path": "/var/log", "operation": "search", "pattern": "*.log", "max_depth": 2},
        ),
        (
            "host_exec",
            {"typed_exec_argv": ["hostname\n-f"], "typed_timeout_seconds": ["12"], "typed_operation_key": ["exec-1"]},
            {"argv": ["hostname", "-f"], "timeout_seconds": 12, "operation_key": "exec-1"},
        ),
        (
            "host_script_run",
            {"typed_script_interpreter": ["python3"], "typed_script_content": ["print('ok')"], "typed_operation_key": ["script-1"]},
            {"interpreter": "python3", "content": "print('ok')", "operation_key": "script-1"},
        ),
        (
            "host_edit",
            {"typed_edit_path": ["/opt/test"], "typed_edit_operation": ["chmod"], "typed_edit_file_mode": ["0600"], "typed_operation_key": ["edit-1"]},
            {"path": "/opt/test", "operation": "chmod", "file_mode": "0600", "operation_key": "edit-1"},
        ),
        (
            "host_service",
            {"typed_service_name": ["sentinel-agent"], "typed_service_action": ["is-active"]},
            {"service": "sentinel-agent", "action": "is-active"},
        ),
        (
            "host_git",
            {"typed_git_path": ["/opt/repo"], "typed_git_operation": ["diff"], "typed_git_staged": ["on"], "typed_git_limit": ["20"]},
            {"path": "/opt/repo", "operation": "diff", "staged": True, "limit": 20},
        ),
        ("job_get", {"typed_job_id": ["job-1"]}, {"job_id": "job-1"}),
        ("audit_recent", {"typed_audit_operation": ["git"], "typed_audit_limit": ["5"]}, {"operation": "git", "limit": 5}),
    ]
    for operation, fields, expected in cases:
        assert build_typed_payload(operation, fields) == expected


def test_operations_dispatches_complete_daily_matrix():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations, policy_backend=_policy_backend())
    cases = [
        ("hosts_list", "", {}, False),
        ("host_capabilities", "host-alpha", {}, False),
        (
            "host_read",
            "host-alpha",
            {"path": "/var/log", "operation": "search", "pattern": "*.log", "max_depth": 2, "max_entries": 25},
            False,
        ),
        ("host_exec", "host-alpha", {"argv": ["hostname"]}, True),
        ("host_script_run", "host-alpha", {"interpreter": "python3", "content": "print('ok')"}, True),
        ("host_edit", "host-alpha", {"path": "/opt/test", "operation": "write", "content": "ok"}, True),
        ("host_service", "host-alpha", {"service": "sentinel-agent", "action": "is-active"}, False),
        ("host_git", "host-alpha", {"operation": "status", "path": "/opt/repo"}, False),
        ("job_get", "", {"job_id": "job-1"}, False),
        ("audit_recent", "host-alpha", {"limit": 5}, False),
    ]
    for operation, host_id, payload, mutating in cases:
        token = _csrf(client.get("/operations").text)
        data = {
            "csrf_token": token,
            "host_id": host_id,
            "operation": operation,
            "payload_json": __import__("json").dumps(payload),
        }
        if mutating:
            data["confirmation"] = "CONFIRM"
        response = client.post("/operations/run", data=data)
        assert response.status_code == 200, (operation, response.text)
    assert [item[1] for item in operations.calls] == [item[0] for item in cases]
    assert all(item[0] == "panel:owner-sub" for item in operations.calls)


def test_operations_page_is_browser_automation_ready():
    response = _client(subject="owner-sub", operations=RecordingOperations()).get("/operations")
    assert response.status_code == 200
    html = response.text
    for marker in (
        'id="operations-form"',
        'id="operations-host"',
        'id="operations-operation"',
        'id="operations-payload-mode-typed"',
        'id="operations-typed-fields"',
        'id="operations-advanced-json"',
        'id="operations-payload"',
        'id="operations-confirmation"',
        'id="operations-run"',
    ):
        assert marker in html
    for operation in (
        "hosts_list",
        "host_capabilities",
        "host_read",
        "host_exec",
        "host_script_run",
        "host_edit",
        "host_service",
        "host_git",
        "job_get",
        "audit_recent",
    ):
        assert f'data-operation-fields="{operation}"' in html
    assert 'data-capabilities="exec,files,git,script_run,services"' in html
    assert 'value="host_exec" data-required-capability="exec"' in html
    assert 'value="host_read" data-required-capability="files"' in html
    assert 'value="host_service" data-required-capability="services"' in html
    assert 'value="host_git" data-required-capability="git"' in html
    expected = {
        "hosts_list": "{}",
        "host_capabilities": "{}",
        "host_read": '{"path":"/etc/os-release"}',
        "host_exec": '{"argv":["hostname"]}',
        "host_script_run": '{"interpreter":"python3","content":"print(\"ok\")"}',
        "host_edit": '{"path":"/opt/sentinel-bs-smoke.txt","operation":"write","content":"ok"}',
        "host_service": '{"service":"sentinel-agent","action":"is-active"}',
        "host_git": '{"operation":"status","path":"/opt/repo"}',
        "job_get": '{"job_id":"job-id"}',
        "audit_recent": '{"limit":10}',
    }
    assert html.count('data-operation-hint=') == 10
    for operation, example in expected.items():
        assert f'data-operation="{operation}"' in html
        assert f'id="operation-example-{operation}"' in html
        for fragment in example.replace('\\"', '"').strip('{}').split(','):
            if fragment:
                assert fragment.split(':', 1)[0].strip('"') in html
    for operation in ("host_exec", "host_script_run", "host_edit"):
        assert f'data-operation="{operation}" data-mutating="true"' in html
    for operation in ("host_service", "host_git"):
        assert f'data-operation="{operation}" data-mutating="conditional"' in html
    assert html.count("read actions do not require CONFIRM; mutations require CONFIRM") == 2
    for operation in ("hosts_list", "host_capabilities", "host_read", "job_get", "audit_recent"):
        assert f'data-operation="{operation}" data-mutating="false"' in html



def test_host_scoped_operation_routes_fix_host_and_filter_operation_family():
    client = _client(subject="owner-sub", operations=RecordingOperations(), policy_backend=_policy_backend())
    expected = {
        "operations": ("host_capabilities", "host_exec", "host_script_run"),
        "files": ("host_read", "host_edit"),
        "services": ("host_service",),
        "git": ("host_git",),
    }
    excluded = set((
        "hosts_list", "host_capabilities", "host_read", "host_exec", "host_script_run",
        "host_edit", "host_service", "host_git", "job_get", "audit_recent",
    ))

    for section, operations in expected.items():
        response = client.get(f"/hosts/host-alpha/{section}")
        assert response.status_code == 200, (section, response.text)
        assert "Alpha" in response.text
        assert 'name="host_id" value="host-alpha"' in response.text
        assert 'id="operations-host"' not in response.text
        assert f'name="host_context" value="{section}"' in response.text
        assert 'name="context_host_id" value="host-alpha"' in response.text
        for operation in operations:
            assert f'value="{operation}"' in response.text
        for operation in excluded - set(operations):
            assert f'<option value="{operation}"' not in response.text


def test_host_scoped_surface_is_truthfully_unavailable_without_capability():
    class ExecOnlyRegistry:
        def public_hosts(self):
            host = EmptyRegistry().public_hosts()[0]
            host["capabilities"] = ["exec"]
            return [host]

    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        registry=ExecOnlyRegistry(),
    )
    response = client.get("/hosts/host-alpha/git")
    assert response.status_code == 200
    assert "Git unavailable for this host" in response.text
    assert 'id="operations-form"' not in response.text


def test_host_scoped_post_rejects_context_host_tampering_before_dispatch():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    page = client.get("/hosts/host-alpha/operations")
    token = _csrf(page.text)

    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-other",
            "host_context": "operations",
            "operation": "host_exec",
            "payload_json": '{"argv":["hostname"]}',
            "confirmation": "CONFIRM",
        },
    )

    assert response.status_code == 400
    assert operations.calls == []


def test_host_scoped_post_returns_to_same_surface_after_dispatch():
    operations = RecordingOperations()
    client = _client(subject="owner-sub", operations=operations)
    page = client.get("/hosts/host-alpha/operations")
    token = _csrf(page.text)

    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "operations",
            "operation": "host_exec",
            "payload_json": '{"argv":["hostname"]}',
            "confirmation": "CONFIRM",
        },
    )

    assert response.status_code == 200
    assert "Operations · Alpha" in response.text
    assert 'name="host_id" value="host-alpha"' in response.text
    assert 'name="host_context" value="operations"' in response.text
    assert [call[1] for call in operations.calls] == ["host_exec"]


def test_host_detail_uses_simple_back_link_without_local_tab_strip():
    client = _client(subject="owner-sub", operations=RecordingOperations(), policy_backend=_policy_backend())
    response = client.get("/hosts/host-alpha")
    assert response.status_code == 200
    assert "Back to Hosts" in response.text
    assert 'class="host-nav"' not in response.text
    for path in (
        "/hosts/host-alpha/operations",
        "/hosts/host-alpha/files",
        "/hosts/host-alpha/services",
        "/hosts/host-alpha/git",
        "/policy/host-alpha/commands",
    ):
        assert path not in response.text


def test_scoped_operations_uses_simple_host_header_without_local_tabs():
    client = _client(subject="owner-sub", operations=RecordingOperations(), policy_backend=_policy_backend())
    for suffix in ("operations", "files", "services", "git"):
        response = client.get(f"/hosts/host-alpha/{suffix}")
        assert response.status_code == 200
        assert "Back to Hosts" in response.text
        assert 'class="host-nav"' not in response.text


def test_scoped_files_use_attested_policy_to_hide_write_when_no_rw_path():
    client = _client(
        subject="owner-sub", operations=RecordingOperations(), policy_backend=_policy_backend(rw=False)
    )
    response = client.get("/hosts/host-alpha/files")
    assert response.status_code == 200
    assert 'value="host_read"' in response.text
    assert 'value="host_edit"' not in response.text
    assert "/etc" in response.text
    assert "Read only" in response.text
    assert '<code>/opt</code>' not in response.text


def test_scoped_services_render_only_attested_service_actions():
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=_policy_backend(service_actions=("status", "is-active")),
    )
    response = client.get("/hosts/host-alpha/services")
    assert response.status_code == 200
    assert 'value="sentinel-agent"' in response.text
    assert 'data-actions="is-active,status"' in response.text or 'data-actions="status,is-active"' in response.text
    assert 'data-policy-service-action="restart"' not in response.text
    assert "sentinel-bs-agent.service" in response.text


def test_scoped_git_hides_mutating_actions_when_policy_has_no_rw_path():
    client = _client(
        subject="owner-sub", operations=RecordingOperations(), policy_backend=_policy_backend(rw=False)
    )
    response = client.get("/hosts/host-alpha/git")
    assert response.status_code == 200
    for action in ("status", "diff", "log", "rev-parse"):
        assert f'data-policy-git-action="{action}"' in response.text
    for action in ("add", "commit", "apply-patch"):
        assert f'data-policy-git-action="{action}"' not in response.text


def test_scoped_policy_surface_fails_closed_when_attested_policy_is_unavailable():
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=SnapshotPolicyBackend(None),
    )
    response = client.get("/hosts/host-alpha/files")
    assert response.status_code == 200
    assert "Root-attested policy state is unavailable" in response.text
    assert 'id="operations-form"' not in response.text


def test_scoped_service_post_rejects_action_outside_attested_policy_before_dispatch():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub",
        operations=operations,
        policy_backend=_policy_backend(service_actions=("status",)),
    )
    page = client.get("/hosts/host-alpha/services")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "services",
            "operation": "host_service",
            "payload_mode": "advanced",
            "payload_json": '{"service":"sentinel-agent","action":"restart"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_scoped_git_post_rejects_mutation_without_attested_rw_path_before_dispatch():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub", operations=operations, policy_backend=_policy_backend(rw=False)
    )
    page = client.get("/hosts/host-alpha/git")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "git",
            "operation": "host_git",
            "payload_mode": "advanced",
            "payload_json": '{"path":"/etc/repo","operation":"commit","message":"x"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_scoped_file_post_rejects_path_outside_attested_roots_before_dispatch():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub", operations=operations, policy_backend=_policy_backend(rw=True)
    )
    page = client.get("/hosts/host-alpha/files")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "files",
            "operation": "host_edit",
            "payload_mode": "advanced",
            "payload_json": '{"path":"/root/outside.txt","operation":"write","content":"x"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_scoped_file_post_rejects_copy_destination_outside_attested_rw_roots():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub", operations=operations, policy_backend=_policy_backend(rw=True)
    )
    page = client.get("/hosts/host-alpha/files")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "files",
            "operation": "host_edit",
            "payload_mode": "advanced",
            "payload_json": '{"path":"/opt/source","operation":"copy","destination":"/root/dest"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_scoped_git_read_rejects_repo_outside_attested_read_roots():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub", operations=operations, policy_backend=_policy_backend(rw=False)
    )
    page = client.get("/hosts/host-alpha/git")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "git",
            "operation": "host_git",
            "payload_mode": "advanced",
            "payload_json": '{"path":"/opt/not-readable","operation":"status"}',
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_scoped_file_copy_allows_read_only_source_to_rw_destination() -> None:
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub", operations=operations, policy_backend=_policy_backend(rw=True)
    )
    page = client.get("/hosts/host-alpha/files")
    token = _csrf(page.text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "files",
            "operation": "host_edit",
            "payload_mode": "advanced",
            "payload_json": '{"path":"/etc/source","operation":"copy","destination":"/opt/dest"}',
            "confirmation": "CONFIRM",
        },
    )
    assert response.status_code == 200
    assert [call[1] for call in operations.calls] == ["host_edit"]
    assert operations.calls[0][2]["path"] == "/etc/source"
    assert operations.calls[0][2]["destination"] == "/opt/dest"


def test_scoped_surfaces_fail_closed_when_attested_feature_is_disabled():
    for section, feature in (("files", "files"), ("services", "services"), ("git", "git")):
        client = _client(
            subject="owner-sub",
            operations=RecordingOperations(),
            policy_backend=_policy_backend(feature_overrides={feature: False}),
        )
        response = client.get(f"/hosts/host-alpha/{section}")
        assert response.status_code == 200
        assert "unavailable for this host" in response.text
        assert 'id="operations-form"' not in response.text


def test_scoped_post_rejects_attested_disabled_feature_before_dispatch():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub",
        operations=operations,
        policy_backend=_policy_backend(feature_overrides={"services": False}),
    )
    page = client.get("/hosts/host-alpha/services")
    assert page.status_code == 200
    # A stale/replayed form must still fail server-side even when the page no longer offers controls.
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "context_host_id": "host-alpha",
            "host_context": "services",
            "operation": "host_service",
            "payload_mode": "advanced",
            "payload_json": '{"service":"sentinel-agent","action":"status"}',
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_host_targeted_service_post_cannot_strip_context_to_bypass_trusted_feature_gate():
    operations = RecordingOperations()
    client = _client(
        subject="owner-sub",
        operations=operations,
        policy_backend=_policy_backend(feature_overrides={"services": False}),
    )
    token = _csrf(client.get("/operations").text)
    response = client.post(
        "/operations/run",
        data={
            "csrf_token": token,
            "host_id": "host-alpha",
            "operation": "host_service",
            "payload_mode": "advanced",
            "payload_json": '{"service":"sentinel-agent","action":"status"}',
        },
    )
    assert response.status_code == 400
    assert operations.calls == []


def test_host_detail_does_not_reintroduce_tabs_or_attest_unused_policy_state():
    backend = _policy_backend(feature_overrides={"files": False})
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=backend,
    )
    response = client.get("/hosts/host-alpha")
    assert response.status_code == 200
    assert backend.snapshot_calls == 0
    assert 'class="host-nav"' not in response.text
    assert "/hosts/host-alpha/services" not in response.text
    assert "/hosts/host-alpha/git" not in response.text


def test_dashboard_overflow_hides_specialist_links_disabled_by_trusted_policy():
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=_policy_backend(
            feature_overrides={"files": False, "services": False, "git": False}
        ),
    )

    response = client.get("/")

    assert response.status_code == 200
    assert "/hosts/host-alpha/operations" in response.text
    assert "/hosts/host-alpha/files" not in response.text
    assert "/hosts/host-alpha/services" not in response.text
    assert "/hosts/host-alpha/git" not in response.text


def test_dashboard_overflow_hides_policy_scoped_links_when_trusted_policy_is_unavailable():
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=SnapshotPolicyBackend(None),
    )

    response = client.get("/")

    assert response.status_code == 200
    assert "/hosts/host-alpha/operations" in response.text
    assert "/hosts/host-alpha/files" not in response.text
    assert "/hosts/host-alpha/services" not in response.text
    assert "/hosts/host-alpha/git" not in response.text


def test_dashboard_and_fragment_do_not_attest_policy_for_overflow_links():
    backend = _policy_backend()
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=backend,
    )

    dashboard = client.get("/")
    fragment = client.get("/fragments/dashboard")

    assert dashboard.status_code == 200
    assert fragment.status_code == 200
    assert backend.snapshot_calls == 0
    assert "/hosts/host-alpha/operations" in dashboard.text
    assert "/hosts/host-alpha/files" not in dashboard.text
    assert "/hosts/host-alpha/services" not in dashboard.text
    assert "/hosts/host-alpha/git" not in dashboard.text


def test_scoped_operations_exposes_only_trusted_specialist_tool_links():
    backend = _policy_backend(feature_overrides={"files": True, "services": False, "git": True})
    client = _client(
        subject="owner-sub",
        operations=RecordingOperations(),
        policy_backend=backend,
    )

    response = client.get("/hosts/host-alpha/operations")

    assert response.status_code == 200
    assert backend.snapshot_calls == 1
    assert "/hosts/host-alpha/files" in response.text
    assert "/hosts/host-alpha/services" not in response.text
    assert "/hosts/host-alpha/git" in response.text
