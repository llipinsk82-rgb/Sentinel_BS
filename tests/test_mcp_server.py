import pytest
from mcp.server.fastmcp.exceptions import ToolError

from sentinel_bs_hub.mcp_server import build_mcp_server

def unpack_result(result):
    if isinstance(result, tuple):
        return result
    return result.content, result.structuredContent


EXPECTED_TOOLS = {
    "host_update",
    "hosts_list",
    "host_capabilities",
    "host_exec",
    "host_script_run",
    "host_read",
    "host_edit",
    "host_service",
    "host_git",
    "job_get",
    "audit_recent",
    "project_memory",
    "project_verify_stage",
}


class DummyService:
    async def host_update(self, host_id, *, project_context=None):
        assert project_context in (None, {"project_id": "SENTINEL_BS", "stage_id": "S4", "task_id": "TEST"})
        return {"job_id": "job-update", "status": "dispatched", "release_id": "a" * 40}

    def hosts_list(self):
        return []

    def host_capabilities(self, host_id):
        return {"host_id": host_id}

    async def host_exec(self, host_id, argv, timeout_seconds=30, operation_key=None):
        return {"job_id": "job-exec"} if operation_key is None else {"job_id": "job-exec", "operation_key": operation_key}

    async def host_script_run(self, host_id, interpreter, content, timeout_seconds=30, operation_key=None):
        return {"job_id": "job-script"}

    async def host_read(
        self,
        host_id,
        path,
        operation="read",
        pattern=None,
        max_depth=3,
        max_entries=200,
        max_bytes=None,
        timeout_seconds=30,
    ):
        return {
            "job_id": "job-read",
            "operation": operation,
            "pattern": pattern,
            "max_depth": max_depth,
            "max_entries": max_entries,
        }

    async def host_edit(
        self,
        host_id,
        path,
        operation,
        content=None,
        old=None,
        destination=None,
        overwrite=False,
        backup_path=None,
        file_mode=None,
        uid=None,
        gid=None,
        content_base64=None,
        sha256=None,
        timeout_seconds=30,
        operation_key=None,
    ):
        result = {
            "job_id": "job-edit",
            "operation": operation,
            "destination": destination,
            "overwrite": overwrite,
        }
        if backup_path is not None:
            result["backup_path"] = backup_path
        if file_mode is not None:
            result["file_mode"] = file_mode
        if uid is not None:
            result["uid"] = uid
        if gid is not None:
            result["gid"] = gid
        if content_base64 is not None:
            result["content_base64"] = content_base64
        if sha256 is not None:
            result["sha256"] = sha256
        return result

    async def host_service(self, host_id, service, action, timeout_seconds=30, operation_key=None):
        return {"job_id": "job-service"}

    async def host_git(
        self,
        host_id,
        operation,
        path,
        paths=None,
        message=None,
        staged=False,
        limit=20,
        ref="HEAD",
        patch=None,
        timeout_seconds=30, operation_key=None,
    ):
        result = {"job_id": "job-git", "operation": operation}
        if patch is not None:
            result["patch"] = patch
        return result

    def job_get(self, job_id):
        return {"found": False, "job_id": job_id}

    def audit_recent(self, host_id=None, operation=None, limit=50):
        return []


@pytest.mark.asyncio
async def test_build_mcp_server_registers_exact_stable_toolset() -> None:
    server = build_mcp_server(DummyService())
    tools = await server.list_tools()

    names = {tool.name for tool in tools}
    assert len(tools) == len(EXPECTED_TOOLS)
    assert names == EXPECTED_TOOLS
    assert not any(
        "trust" in name
        or "rotation" in name
        or "authority" in name
        or "campaign" in name
        for name in names
    )
    assert not any("os1" in name or "franek" in name for name in names)


@pytest.mark.asyncio
async def test_registered_tools_delegate_to_service() -> None:
    server = build_mcp_server(DummyService())

    result = await server.call_tool(
        "host_exec",
        {"host_id": "host-1", "argv": ["echo", "ok"], "timeout_seconds": 5},
    )

    content, structured = unpack_result(result)
    assert content
    assert structured == {"job_id": "job-exec"}


@pytest.mark.asyncio
async def test_host_read_keeps_exact_tool_count_and_exposes_structured_discovery() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    result = await server.call_tool(
        "host_read",
        {
            "host_id": "host-1",
            "path": "/var/log",
            "operation": "search",
            "pattern": "*.log",
            "max_depth": 2,
            "max_entries": 25,
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {
        "job_id": "job-read",
        "operation": "search",
        "pattern": "*.log",
        "max_depth": 2,
        "max_entries": 25,
    }

    snapshot_result = await server.call_tool(
        "host_read",
        {
            "host_id": "host-1",
            "path": "/opt/project",
            "operation": "project_snapshot",
            "max_depth": 4,
            "max_entries": 50,
        },
    )
    _snapshot_content, snapshot_structured = unpack_result(snapshot_result)
    assert snapshot_structured == {
        "job_id": "job-read",
        "operation": "project_snapshot",
        "pattern": None,
        "max_depth": 4,
        "max_entries": 50,
    }


@pytest.mark.asyncio
async def test_host_tools_expose_inline_binary_transfer_without_new_tool() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    download = await server.call_tool(
        "host_read",
        {
            "host_id": "host-1",
            "path": "/tmp/payload.bin",
            "operation": "download",
            "max_bytes": 4096,
        },
    )
    _download_content, download_structured = unpack_result(download)
    assert download_structured["operation"] == "download"

    upload = await server.call_tool(
        "host_edit",
        {
            "host_id": "host-1",
            "path": "/tmp/payload.bin",
            "operation": "upload",
            "content_base64": "aGk=",
            "sha256": "8f434346648f6b96df89dda901c5176b10a6d83961dd3c1ac88b59b2dc327aa4",
            "overwrite": False,
            "operation_key": "upload-1",
        },
    )
    _upload_content, upload_structured = unpack_result(upload)
    assert upload_structured["operation"] == "upload"
    assert upload_structured["content_base64"] == "aGk="


@pytest.mark.asyncio
async def test_host_edit_exposes_copy_move_without_changing_tool_count() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    result = await server.call_tool(
        "host_edit",
        {
            "host_id": "host-1",
            "path": "/tmp/source",
            "operation": "copy",
            "destination": "/tmp/copied",
            "overwrite": False,
            "operation_key": "copy-1",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {
        "job_id": "job-edit",
        "operation": "copy",
        "destination": "/tmp/copied",
        "overwrite": False,
    }


@pytest.mark.asyncio
async def test_host_edit_exposes_delete_with_required_recovery_path() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    result = await server.call_tool(
        "host_edit",
        {
            "host_id": "host-1",
            "path": "/tmp/delete-me",
            "operation": "delete",
            "backup_path": "/tmp/recovery/delete-me.bak",
            "operation_key": "delete-1",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {
        "job_id": "job-edit",
        "operation": "delete",
        "destination": None,
        "overwrite": False,
        "backup_path": "/tmp/recovery/delete-me.bak",
    }


@pytest.mark.asyncio
async def test_host_edit_exposes_typed_chmod_and_chown_without_new_tools() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    chmod_result = await server.call_tool(
        "host_edit",
        {
            "host_id": "host-1",
            "path": "/tmp/metadata",
            "operation": "chmod",
            "file_mode": "0600",
            "operation_key": "chmod-1",
        },
    )
    _content, chmod_structured = unpack_result(chmod_result)
    assert chmod_structured["operation"] == "chmod"
    assert chmod_structured["file_mode"] == "0600"

    chown_result = await server.call_tool(
        "host_edit",
        {
            "host_id": "host-1",
            "path": "/tmp/metadata",
            "operation": "chown",
            "uid": 1234,
            "gid": 2345,
            "operation_key": "chown-1",
        },
    )
    _content, chown_structured = unpack_result(chown_result)
    assert chown_structured["operation"] == "chown"
    assert chown_structured["uid"] == 1234
    assert chown_structured["gid"] == 2345


@pytest.mark.asyncio
async def test_structured_admin_parity_matrix_is_pinned_in_public_schema() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    assert tools["host_read"].inputSchema["properties"]["operation"]["enum"] == [
        "read", "stat", "list", "search", "project_snapshot", "download"
    ]
    assert tools["host_edit"].inputSchema["properties"]["operation"]["enum"] == [
        "write", "append", "replace", "copy", "move", "delete", "chmod", "chown", "upload"
    ]
    assert tools["host_service"].inputSchema["properties"]["action"]["enum"] == [
        "status", "is-active", "is-enabled", "start", "stop", "restart", "reload"
    ]
    assert tools["host_git"].inputSchema["properties"]["operation"]["enum"] == [
        "status", "diff", "log", "rev-parse", "add", "commit", "apply-patch"
    ]


@pytest.mark.asyncio
async def test_host_service_schema_exposes_read_checks_and_rejects_unknown_actions() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    result = await server.call_tool(
        "host_service",
        {
            "host_id": "host-1",
            "service": "sentinel-agent",
            "action": "is-enabled",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {"job_id": "job-service"}

    with pytest.raises(ToolError, match="validation error"):
        await server.call_tool(
            "host_service",
            {
                "host_id": "host-1",
                "service": "sentinel-agent",
                "action": "destroy",
            },
        )


@pytest.mark.asyncio
async def test_host_edit_rejects_boolean_chown_ids_before_service() -> None:
    server = build_mcp_server(DummyService())

    with pytest.raises(ToolError, match="validation error"):
        await server.call_tool(
            "host_edit",
            {
                "host_id": "host-1",
                "path": "/tmp/metadata",
                "operation": "chown",
                "uid": True,
                "operation_key": "bool-uid-check",
            },
        )


@pytest.mark.asyncio
async def test_host_service_parameter_does_not_shadow_service_backend() -> None:
    server = build_mcp_server(DummyService())
    result = await server.call_tool(
        "host_service",
        {
            "host_id": "host-1",
            "service": "sentinel-bs-agent.service",
            "action": "status",
            "operation_key": "svc-status-1",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {"job_id": "job-service"}


@pytest.mark.asyncio
async def test_host_git_schema_exposes_apply_patch_without_new_tool() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}
    assert set(tools) == EXPECTED_TOOLS

    patch = "diff --git a/a.txt b/a.txt\n--- a/a.txt\n+++ b/a.txt\n@@ -1 +1 @@\n-a\n+b\n"
    result = await server.call_tool(
        "host_git",
        {
            "host_id": "host-1",
            "operation": "apply-patch",
            "path": "/opt/repo",
            "patch": patch,
            "operation_key": "patch-1",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {"job_id": "job-git", "operation": "apply-patch", "patch": patch}

    with pytest.raises(ToolError, match="validation error"):
        await server.call_tool(
            "host_git",
            {"host_id": "host-1", "operation": "destroy", "path": "/opt/repo"},
        )


@pytest.mark.asyncio
async def test_tool_descriptions_document_scope_boundary() -> None:
    server = build_mcp_server(DummyService())
    tools = {tool.name: tool for tool in await server.list_tools()}

    assert "sentinel:read" in (tools["hosts_list"].description or "")
    assert "sentinel:read" in (tools["host_read"].description or "")
    assert "sentinel:write" in (tools["host_exec"].description or "")
    assert "sentinel:read" in (tools["host_git"].description or "")
    assert "sentinel:write" in (tools["host_git"].description or "")


@pytest.mark.asyncio
async def test_mutation_tool_accepts_optional_operation_key() -> None:
    server = build_mcp_server(DummyService())
    result = await server.call_tool(
        "host_exec",
        {
            "host_id": "host-1",
            "argv": ["echo", "ok"],
            "operation_key": "chat-turn-123",
        },
    )
    _content, structured = unpack_result(result)
    assert structured == {"job_id": "job-exec", "operation_key": "chat-turn-123"}


@pytest.mark.asyncio
async def test_read_only_tool_annotations_are_exposed_by_mcp_schema() -> None:
    tools = {tool.name: tool for tool in await build_mcp_server(DummyService()).list_tools()}
    read_only = {"hosts_list", "host_capabilities", "host_read", "audit_recent", "project_memory"}
    assert set(tools) == EXPECTED_TOOLS
    for name in read_only:
        assert tools[name].annotations is not None
        assert tools[name].annotations.readOnlyHint is True
    for name in EXPECTED_TOOLS - read_only:
        assert tools[name].annotations is None or tools[name].annotations.readOnlyHint is not True


@pytest.mark.asyncio
async def test_host_update_schema_and_dispatch():
    server = build_mcp_server(DummyService())
    tool = next(t for t in await server.list_tools() if t.name == "host_update")
    assert set(tool.inputSchema["properties"]) == {"host_id", "project_context"}
    assert tool.inputSchema["required"] == ["host_id"]
    _, result = unpack_result(await server.call_tool("host_update", {
        "host_id": "host-1",
        "project_context": {"project_id": "SENTINEL_BS", "stage_id": "S4", "task_id": "TEST"},
    }))
    assert result == {"job_id": "job-update", "status": "dispatched", "release_id": "a" * 40}
