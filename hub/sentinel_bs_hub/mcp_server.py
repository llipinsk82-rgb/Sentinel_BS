from __future__ import annotations

from typing import Literal
import math
import os

from mcp.server.fastmcp import FastMCP
from mcp.types import ToolAnnotations
from mcp.server.transport_security import TransportSecuritySettings
from pydantic import BaseModel, ConfigDict, StrictInt

import functools

from .mcp_compact import lean_tool, resolve_profile, shape_job, shape_hosts, shape_audit
from .mcp_tools import MCPToolService


DEFAULT_MCP_ALLOWED_HOSTS = ["127.0.0.1:*", "localhost:*", "[::1]:*"]
DEFAULT_MCP_ALLOWED_ORIGINS = [
    "http://127.0.0.1:*",
    "http://localhost:*",
    "http://[::1]:*",
]


class ProjectCriterionResult(BaseModel):
    model_config = ConfigDict(extra="forbid")
    criterion_id: str
    outcome: Literal["PASS", "FAIL", "UNKNOWN"]
    operation_ids: list[str]


def build_mcp_server(
    service: MCPToolService,
    *,
    allowed_hosts: list[str] | None = None,
    allowed_origins: list[str] | None = None,
    response_profile: str | None = None,
) -> FastMCP:
    """response_profile: 'legacy' (default) or 'compact'; env SENTINEL_BS_MCP_RESPONSE_PROFILE."""
    profile = resolve_profile(response_profile)
    lean = functools.partial(lean_tool, profile=profile)
    security = TransportSecuritySettings(
        enable_dns_rebinding_protection=True,
        allowed_hosts=list(DEFAULT_MCP_ALLOWED_HOSTS if allowed_hosts is None else allowed_hosts),
        allowed_origins=list(DEFAULT_MCP_ALLOWED_ORIGINS if allowed_origins is None else allowed_origins),
    )
    mcp = FastMCP(
        "Sentinel_BS",
        stateless_http=True,
        json_response=True,
        transport_security=security,
    )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    @lean(shape_hosts)
    def hosts_list(verbose: bool = False) -> list[dict[str, object]]:
        """Requires sentinel:read. List enrolled hosts and current public runtime metadata."""
        return service.hosts_list()

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    @lean()
    def host_capabilities(host_id: str) -> dict[str, object]:
        """Requires sentinel:read. Return public metadata and advertised capabilities for one host."""
        return service.host_capabilities(host_id)

    @mcp.tool()
    @lean(shape_job)
    async def host_update(
        host_id: str,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Requires sentinel:write. Update one host to the published Agent release. Monitor with job_get."""
        return await service.host_update(host_id, project_context=project_context)

    @mcp.tool()
    @lean(shape_job)
    async def host_exec(
        host_id: str,
        argv: list[str],
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Requires sentinel:write. Submit an allowlisted argv command job to a host."""
        return await service.host_exec(
            host_id, argv, timeout_seconds=timeout_seconds, operation_key=operation_key,
            **({"project_context": project_context} if project_context is not None else {}),
        )

    @mcp.tool()
    @lean(shape_job)
    async def host_script_run(
        host_id: str,
        interpreter: str,
        content: str,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Requires sentinel:write. Submit an allowlisted script job to a host."""
        return await service.host_script_run(
            host_id,
            interpreter,
            content,
            timeout_seconds=timeout_seconds,
            operation_key=operation_key,
            **({"project_context": project_context} if project_context is not None else {}),
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    @lean(shape_job)
    async def host_read(
        host_id: str,
        path: str,
        operation: Literal["read", "stat", "list", "search", "project_snapshot", "download"] = "read",
        pattern: str | None = None,
        max_depth: int = 3,
        max_entries: int = 200,
        max_bytes: int | None = None,
        byte_offset: StrictInt | None = None,
        file_version: str | None = None,
        timeout_seconds: float = 30,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Requires sentinel:read. Policy-scoped read/stat/list/search/project snapshot without adding another MCP tool."""
        return await service.host_read(
            host_id,
            path,
            operation=operation,
            pattern=pattern,
            max_depth=max_depth,
            max_entries=max_entries,
            max_bytes=max_bytes,
            timeout_seconds=timeout_seconds,
            **({"byte_offset": byte_offset} if byte_offset is not None else {}),
            **({"file_version": file_version} if file_version is not None else {}),
            **({"project_context": project_context} if project_context is not None else {}),
        )

    @mcp.tool()
    @lean(shape_job)
    async def host_edit(
        host_id: str,
        path: str,
        operation: Literal[
            "write",
            "append",
            "replace",
            "copy",
            "move",
            "delete",
            "chmod",
            "chown",
            "upload",
        ],
        content: str | None = None,
        old: str | None = None,
        destination: str | None = None,
        overwrite: bool = False,
        backup_path: str | None = None,
        file_mode: str | None = None,
        uid: StrictInt | None = None,
        gid: StrictInt | None = None,
        content_base64: str | None = None,
        sha256: str | None = None,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Requires sentinel:write. Policy-scoped text/file mutation with typed recovery and metadata operations."""
        return await service.host_edit(
            host_id,
            path,
            operation,
            content,
            old=old,
            destination=destination,
            overwrite=overwrite,
            backup_path=backup_path,
            file_mode=file_mode,
            uid=uid,
            gid=gid,
            content_base64=content_base64,
            sha256=sha256,
            timeout_seconds=timeout_seconds,
            operation_key=operation_key,
            **({"project_context": project_context} if project_context is not None else {}),
        )

    tool_service = service

    @mcp.tool()
    @lean(shape_job)
    async def host_service(
        host_id: str,
        service: str,
        action: Literal["status", "is-active", "is-enabled", "start", "stop", "restart", "reload"],
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Read checks require sentinel:read; policy-scoped service mutations require sentinel:write."""
        return await tool_service.host_service(
            host_id,
            service,
            action,
            timeout_seconds=timeout_seconds,
            operation_key=operation_key,
            **({"project_context": project_context} if project_context is not None else {}),
        )

    @mcp.tool()
    @lean(shape_job)
    async def host_git(
        host_id: str,
        operation: Literal["status", "diff", "log", "rev-parse", "add", "commit", "apply-patch"],
        path: str,
        paths: list[str] | None = None,
        message: str | None = None,
        staged: bool = False,
        limit: int = 20,
        ref: str = "HEAD",
        patch: str | None = None,
        timeout_seconds: float = 30,
        operation_key: str | None = None,
        project_context: dict[str, str] | None = None,
    ) -> dict[str, object]:
        """Read Git actions require sentinel:read; policy-scoped mutations require sentinel:write."""
        return await service.host_git(
            host_id,
            operation,
            path,
            paths=paths,
            message=message,
            staged=staged,
            limit=limit,
            ref=ref,
            patch=patch,
            timeout_seconds=timeout_seconds,
            operation_key=operation_key,
            **({"project_context": project_context} if project_context is not None else {}),
        )

    @mcp.tool()
    @lean(shape_job)
    async def job_get(
        job_id: str,
        action: Literal["get", "cancel"] = "get",
        output_offset: StrictInt | None = None,
        max_output_chars: StrictInt | None = None,
        verbose: bool = False,
        wait_seconds: float = 0,
    ) -> dict[str, object]:
        """Get job state/output, or cancel. get: sentinel:read; cancel: sentinel:write.

        Long stdout/stderr is shown head+tail (default 6000 chars); page with
        output_offset (+max_output_chars). verbose=true returns the full record.
        """
        if action == "cancel":
            if wait_seconds:
                raise ValueError("wait_seconds is only valid for action=get")
            return await service.job_cancel(job_id)
        if output_offset is not None and output_offset < 0:
            raise ValueError("output_offset must be nonnegative")
        if max_output_chars is not None and not 1 <= max_output_chars <= 200_000:
            raise ValueError("max_output_chars must be 1..200000")
        if not math.isfinite(wait_seconds) or wait_seconds < 0:
            raise ValueError("wait_seconds must be finite and nonnegative")
        if wait_seconds:
            configured_cap = float(os.environ.get("SENTINEL_BS_MCP_MAX_WAIT_SECONDS", "25"))
            if not math.isfinite(configured_cap) or configured_cap <= 0:
                raise ValueError("SENTINEL_BS_MCP_MAX_WAIT_SECONDS must be positive and finite")
            return await service.job_wait(job_id, min(wait_seconds, configured_cap, 25))
        return service.job_get(job_id)

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    @lean(lambda value, kwargs: shape_audit(
        value, kwargs, job_lookup=getattr(getattr(service, "jobs", None), "get", None)
    ))
    def audit_recent(
        host_id: str | None = None,
        operation: str | None = None,
        limit: int | None = None,
        verbose: bool = False,
    ) -> list[dict[str, object]]:
        """Requires sentinel:read. Return recent redacted audit events with optional filters."""
        return service.audit_recent(
            host_id=host_id,
            operation=operation,
            limit=limit if limit is not None else (10 if profile == "compact" else 50),
        )

    @mcp.tool(annotations=ToolAnnotations(readOnlyHint=True))
    @lean()
    def project_memory(
        action: Literal["checkpoint", "history", "operation", "verifications", "rejections", "runner_history"] = "checkpoint",
        project_id: str | None = None,
        operation_id: str | None = None,
        stage_id: str | None = None,
        task_id: str | None = None,
        host_id: str | None = None,
        since: str | None = None,
        until: str | None = None,
        execution_status: str | None = None,
        outcome: Literal["PASS", "FAIL", "UNKNOWN"] | None = None,
        failures_only: bool = False,
        cursor: StrictInt | None = None,
        limit: StrictInt = 20,
    ) -> dict[str, object]:
        """Requires sentinel:read. Compact project checkpoint and paged technical history.

        Specify project_id explicitly. Use action=operation for an operation UUID.
        Execution success is not stage verification. No raw payloads in this response.
        """
        return service.project_memory(
            action, project_id=project_id, operation_id=operation_id,
            stage_id=stage_id, task_id=task_id, host_id=host_id,
            since=since, until=until, execution_status=execution_status,
            failures_only=failures_only, outcome=outcome, cursor=cursor, limit=limit,
        )

    @mcp.tool()
    @lean()
    def project_verify_stage(
        project_id: str,
        stage_id: str,
        plan_revision: str,
        expected_criteria: list[str],
        results: list[ProjectCriterionResult],
    ) -> dict[str, object]:
        """Requires sentinel:write. Record a verifier review of canonical stage criteria.

        Caller must check the complete criterion set against the approved Git
        revision. Evidence IDs must refer to actual jobs in this project/stage.
        Exit code 0 alone never verifies the stage.
        """
        return service.project_verify_stage(
            project_id, stage_id, plan_revision, expected_criteria,
            [item.model_dump() for item in results],
        )

    return mcp
