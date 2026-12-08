import os
from pathlib import Path
import pytest
from sentinel_bs_agent.windows.policy import CommandRule, LocalPolicy, PolicyDenied
from sentinel_bs_agent.windows.executor import OperationExecutor, OperationRequest

pytestmark = pytest.mark.skipif(os.name != "nt", reason="native Windows")
SYSTEM = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "System32"
HOSTNAME = SYSTEM / "hostname.exe"
POWERSHELL = SYSTEM / "WindowsPowerShell" / "v1.0" / "powershell.exe"

def policy(*rules):
    return LocalPolicy(capabilities=frozenset({"exec", "script_run"}), command_rules=rules)

@pytest.mark.parametrize("name", ["hostname", "hostname.exe", "HOSTNAME.EXE", str(HOSTNAME), str(HOSTNAME.with_suffix(""))])
@pytest.mark.asyncio
async def test_exec_alias_is_pinned(name):
    p = policy(CommandRule("hostname.exe", executable_path=str(HOSTNAME)))
    result = await OperationExecutor(p).execute(OperationRequest("exec", {"argv": [name]}))
    assert result.exit_code == 0, result
    assert result.stdout.strip()

@pytest.mark.asyncio
async def test_script_alias_is_pinned():
    p = policy(CommandRule("powershell.exe", executable_path=str(POWERSHELL)))
    result = await OperationExecutor(p).execute(OperationRequest("script_run", {"interpreter": "powershell", "content": "Write-Output 'alias-marker'"}))
    assert result.exit_code == 0, result
    assert "alias-marker" in result.stdout

def test_deny_foreign_and_relative_paths(tmp_path):
    p = policy(CommandRule("hostname.exe", executable_path=str(HOSTNAME)))
    for name in (str(tmp_path / "hostname.exe"), ".\\hostname.exe", "hostname.cmd", r"\\server\share\hostname.exe"):
        with pytest.raises(PolicyDenied):
            p.resolve_exec_rule([name])

def test_alias_keeps_argv_restriction():
    p = policy(CommandRule("hostname.exe", allowed_argv=frozenset({()}), executable_path=str(HOSTNAME)))
    p.resolve_exec_rule(["hostname"])
    with pytest.raises(PolicyDenied):
        p.resolve_exec_rule(["hostname", "unexpected"])
    with pytest.raises(PolicyDenied):
        p.authorize_script("hostname")

def test_alias_collision_and_explicit_disambiguation():
    second = SYSTEM / "whoami.exe"
    p = policy(CommandRule("hostname.exe", executable_path=str(HOSTNAME)), CommandRule("hostname.exe", executable_path=str(second)))
    with pytest.raises(PolicyDenied):
        p.resolve_exec_rule(["hostname.exe"])
    assert p.resolve_exec_rule([str(HOSTNAME)]).executable_path == str(HOSTNAME)

def test_config_resolves_bare_system_command(tmp_path, monkeypatch):
    from sentinel_bs_agent.windows.config import ConfigManager
    fake = tmp_path / "hostname.exe"
    fake.touch()
    monkeypatch.chdir(tmp_path)
    monkeypatch.setenv("PATH", str(tmp_path))
    cfg = tmp_path / "config.yaml"
    cfg.write_text("allowed_commands: [hostname]\nfeatures:\n  exec: true\n", encoding="utf-8")
    p = ConfigManager(cfg).load().policy
    assert Path(p.resolve_exec_rule(["hostname.exe"]).executable_path) == HOSTNAME
    with pytest.raises(PolicyDenied):
        p.resolve_exec_rule([str(fake)])

def test_config_collision_with_two_explicit_paths(tmp_path):
    import yaml
    from sentinel_bs_agent.windows.config import ConfigManager
    second = tmp_path / "hostname.exe"
    second.touch()
    cfg = tmp_path / "config.yaml"
    cfg.write_text(yaml.safe_dump({"allowed_commands": [str(HOSTNAME), str(second)], "features": {"exec": True}}), encoding="utf-8")
    p = ConfigManager(cfg).load().policy
    with pytest.raises(PolicyDenied, match="ambiguous"):
        p.resolve_exec_rule(["hostname"])
    assert Path(p.resolve_exec_rule([str(HOSTNAME)]).executable_path) == HOSTNAME
    assert Path(p.resolve_exec_rule([str(second)]).executable_path) == second

@pytest.mark.asyncio
async def test_restricted_and_privileged_scripts_denied():
    for rule in (
        CommandRule("powershell.exe", allowed_subcommands=frozenset({"-NoProfile"}), executable_path=str(POWERSHELL)),
        CommandRule("powershell.exe", privileged=True, executable_path=str(POWERSHELL)),
    ):
        result = await OperationExecutor(policy(rule)).execute(OperationRequest("script_run", {"interpreter": "powershell", "content": "Write-Output 'unexpected'"}))
        assert result.error_code == "policy_denied"
        assert not result.stdout

@pytest.mark.asyncio
async def test_pinned_argv_passed_without_rewriting_arguments(monkeypatch):
    from sentinel_bs_agent.windows.executor import ExecutionResult, ExecutionStatus
    argv = ["hostname", "two words", '"quoted"', "&|<>"]
    seen = []
    async def capture(self, actual, **kwargs):
        seen.extend(actual)
        return ExecutionResult(ExecutionStatus.SUCCESS, 0, "", "", False, 0)
    monkeypatch.setattr(OperationExecutor, "_run_process", capture)
    result = await OperationExecutor(policy(CommandRule("hostname.exe", executable_path=str(HOSTNAME)))).execute(OperationRequest("exec", {"argv": argv}))
    assert result.exit_code == 0
    assert seen == [str(HOSTNAME), *argv[1:]]

@pytest.mark.asyncio
async def test_writable_executable_denied(tmp_path, monkeypatch):
    import shutil
    from sentinel_bs_agent.windows import windows_acl
    target = tmp_path / "hostname.exe"
    shutil.copyfile(HOSTNAME, target)
    def deny(path):
        raise PermissionError("Windows executable path writable by untrusted principal")
    monkeypatch.setattr(windows_acl, "verify_executable_security", deny)
    p = policy(CommandRule("hostname.exe", executable_path=str(target)))
    result = await OperationExecutor(p).execute(OperationRequest("exec", {"argv": ["hostname"]}))
    assert result.error_code == "policy_denied"
    assert not result.stdout

@pytest.mark.asyncio
async def test_actual_user_writable_executable_is_denied(tmp_path):
    import shutil
    target = tmp_path / "hostname.exe"
    shutil.copyfile(HOSTNAME, target)
    p = policy(CommandRule("hostname.exe", executable_path=str(target)))
    result = await OperationExecutor(p).execute(OperationRequest("exec", {"argv": ["hostname"]}))
    assert result.error_code == "policy_denied", result
    assert not result.stdout

@pytest.mark.asyncio
async def test_real_git_aliases():
    from sentinel_bs_agent.windows.config import ConfigManager
    import tempfile
    import yaml
    target = Path(os.environ["ProgramFiles"]) / "Git" / "cmd" / "git.exe"
    if not target.is_file():
        pytest.skip("Git not installed in Program Files")
    with tempfile.TemporaryDirectory() as d:
        cfg = Path(d) / "config.yaml"
        cfg.write_text(yaml.safe_dump({"allowed_commands": [str(target)], "features": {"exec": True}}), encoding="utf-8")
        p = ConfigManager(cfg).load().policy
        for name in ("git", "GIT.EXE", str(target)):
            result = await OperationExecutor(p).execute(OperationRequest("exec", {"argv": [name, "--version"]}))
            assert result.exit_code == 0, result
            assert "git version" in result.stdout

@pytest.mark.parametrize("name", ["powershell", "PowerShell.EXE", str(POWERSHELL), str(POWERSHELL.with_suffix(""))])
@pytest.mark.asyncio
async def test_script_variants_same_binary(name):
    p = policy(CommandRule("powershell.exe", executable_path=str(POWERSHELL)))
    result = await OperationExecutor(p).execute(OperationRequest("script_run", {"interpreter": name, "content": "Write-Output 'script-variant-marker'"}))
    assert result.exit_code == 0, result
    assert "script-variant-marker" in result.stdout

@pytest.mark.asyncio
async def test_missing_target_has_clear_error(tmp_path):
    missing = tmp_path / "hostname.exe"
    p = policy(CommandRule("hostname.exe", executable_path=str(missing)))
    result = await OperationExecutor(p).execute(OperationRequest("exec", {"argv": ["hostname"]}))
    assert result.error_code in {"os_error", "not_found", "policy_denied"}, result
    assert result.exit_code is None

def test_com_rule_is_not_an_exe_alias():
    p = policy(CommandRule("sample.com", executable_path=str(SYSTEM / "sample.com")))
    for value in ("sample", "sample.exe", "sample.cmd", "sample.bat"):
        with pytest.raises(PolicyDenied):
            p.resolve_exec_rule([value])
    assert p.resolve_exec_rule(["SAMPLE.COM"]).command == "sample.com"

def test_extensionless_full_path_never_authorizes_foreign_binary(tmp_path):
    p = policy(CommandRule("hostname.exe", executable_path=str(HOSTNAME)))
    for value in (str(tmp_path / "hostname"), str(tmp_path / "hostname.cmd"), str(tmp_path / "hostname.exe"), str(SYSTEM / "subdir" / ".." / "hostname")):
        with pytest.raises(PolicyDenied):
            p.resolve_exec_rule([value])
