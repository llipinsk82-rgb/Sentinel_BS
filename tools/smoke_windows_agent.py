"""Exercise an installed Windows service against an isolated local Hub."""
import asyncio
import base64
import hashlib
import json
import uuid
import os
import sys
from pathlib import Path

from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


async def smoke(base_url: str, host_id: str, admin: bool = False) -> None:
    async with streamable_http_client(base_url + "/mcp") as streams:
        async with ClientSession(streams[0], streams[1]) as session:
            await session.initialize()

            async def tool(name, args):
                result = await session.call_tool(name, args)
                assert not result.isError, name
                return result.structuredContent

            async def job(name, **args):
                submission = await tool(name, {"host_id": host_id, **args})
                deadline = asyncio.get_running_loop().time() + 40
                while asyncio.get_running_loop().time() < deadline:
                    record = await tool("job_get", {"job_id": submission["job_id"]})
                    if record.get("status") in {"success", "failed", "timeout", "cancelled"}:
                        return record
                    await asyncio.sleep(0.1)
                raise AssertionError("job did not finish")

            who = await job("host_exec", argv=[str(Path(os.environ["SystemRoot"]) / "System32/whoami.exe")])
            assert who["status"] == "success", who
            expected_identity = r"nt authority\system" if admin else r"nt service\sentinelbs"
            assert who["stdout"].strip().lower() == expected_identity, who
            workspace = Path(os.environ["ProgramData"]) / "SentinelBS/workspace"
            path = str(workspace / "smoke.txt")
            assert (await job("host_edit", path=path, operation="write", content="scm-smoke"))["status"] == "success"
            read = await job("host_read", path=path)
            assert read["status"] == "success" and "scm-smoke" in read["stdout"], read
            binary_path = str(workspace / ("smoke-" + uuid.uuid4().hex + ".bin"))
            binary = bytes(range(256))
            digest = hashlib.sha256(binary).hexdigest()
            args = {"path": binary_path, "operation": "upload",
                    "content_base64": base64.b64encode(binary).decode("ascii"),
                    "sha256": digest}
            uploaded = await job("host_edit", **args)
            assert uploaded["status"] == "success", uploaded
            duplicate = await job("host_edit", **args)
            assert duplicate["error_code"] == "destination_exists", duplicate
            metadata = await job("host_read", path=binary_path, operation="stat")
            assert metadata["status"] == "success", metadata
            assert json.loads(metadata["stdout"])["size"] == len(binary)
            listing = await job("host_read", path=str(workspace), operation="list")
            assert listing["status"] == "success", listing
            assert Path(binary_path).name in {e["path"] for e in json.loads(listing["stdout"])["entries"]}
            downloaded = await job("host_read", path=binary_path, operation="download")
            assert downloaded["status"] == "success", downloaded
            payload = json.loads(downloaded["stdout"])
            assert payload["sha256"] == digest and base64.b64decode(payload["content_base64"]) == binary
            search = await job("host_read", path=str(workspace), operation="search", pattern="*.bin")
            assert search["status"] == "success", search
            assert Path(binary_path).name in {e["path"] for e in json.loads(search["stdout"])["matches"]}
            snapshot = await job("host_read", path=str(workspace), operation="project_snapshot")
            assert snapshot["status"] == "success", snapshot
            assert json.loads(snapshot["stdout"])["extensions"][".bin"] >= 1
            copy_path = binary_path + ".copy"
            moved_path = binary_path + ".moved"
            backup_path = binary_path + ".backup"
            assert (await job("host_edit", path=binary_path, operation="copy", destination=copy_path))["status"] == "success"
            assert (await job("host_edit", path=copy_path, operation="move", destination=moved_path))["status"] == "success"
            assert (await job("host_edit", path=moved_path, operation="delete", backup_path=backup_path))["status"] == "success"
            archived = await job("host_read", path=backup_path, operation="download")
            assert archived["status"] == "success" and json.loads(archived["stdout"])["sha256"] == digest
            assert (await job("host_read", path=moved_path))["status"] == "failed"
            print("SCM agent stat, list, binary transfer, discovery, copy/move and backup-delete: PASS")
            if admin:
                command = await job(
                    "host_exec",
                    argv=[str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe"), "/c", "echo admin-ok"],
                )
                assert command["status"] == "success" and "admin-ok" in command["stdout"], command
                script = await job(
                    "host_script_run",
                    interpreter="powershell.exe",
                    content="whoami\n",
                )
                assert script["status"] == "success", script
                assert script["stdout"].strip().lower() == r"nt authority\system", script
                hosts = await job(
                    "host_read",
                    path=str(Path(os.environ["SystemRoot"]) / "System32/drivers/etc/hosts"),
                )
                assert hosts["status"] == "success", hosts
                status = await job("host_service", service="sentinelbs", action="status")
                assert status["status"] == "success", status
                print("SCM Admin exec, PowerShell, root files and service control: PASS")
            else:
                denied = await job(
                    "host_exec",
                    argv=[str(Path(os.environ["SystemRoot"]) / "System32/cmd.exe"), "/c", "echo denied"],
                )
                assert denied["status"] == "failed", denied
                denied_file = await job(
                    "host_read",
                    path=str(Path(os.environ["ProgramData"]) / "SentinelBS/identity.json"),
                )
                assert denied_file["status"] == "failed", denied_file
                status = await job("host_service", service="eventlog", action="status")
                assert status["status"] == "success", status
                print("SCM Standard exec, scoped files, denial and services: PASS")
            audit = await tool("audit_recent", {"host_id": host_id})
            assert audit["result"], "missing audit records"


if __name__ == "__main__":
    asyncio.run(smoke(sys.argv[1], sys.argv[2], len(sys.argv) > 3 and sys.argv[3] == "admin"))
