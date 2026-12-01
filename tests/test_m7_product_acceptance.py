from __future__ import annotations

import ast
from pathlib import Path

import yaml


REPO = Path(__file__).resolve().parents[1]
PARITY_DOC = REPO / "docs" / "M7_SENTINELX_PARITY.md"

REFERENCE_PLAYBOOKS = {
    "add_allowed_command",
    "add_allowed_read_path",
    "add_service",
    "create_binary_playbook",
    "docker_debug",
    "drop_share",
    "network_debug",
    "nginx_debug",
    "ports_debug",
    "sentinelx_meta",
    "sync_sentinelx_config",
    "systemd_debug",
    "update_sentinelx_code",
}

EXPECTED_ROWS = {
    "SX-CFG-01": "INTENTIONAL-NONPARITY",
    "SX-CFG-02": "INTENTIONAL-NONPARITY",
    "SX-CFG-03": "INTENTIONAL-NONPARITY",
    "SX-CFG-04": "INTENTIONAL-NONPARITY",
    "SX-TOOL-01": "PASS",
    "SX-TOOL-02": "PASS",
    "SX-TOOL-03": "PASS",
    "SX-TOOL-04": "PASS",
    "SX-TOOL-05": "PASS",
    "SX-TOOL-06": "PASS",
    "SX-TOOL-07": "PASS",
    "SX-TOOL-08": "PASS",
    "SX-TOOL-09": "PASS",
    "SX-TOOL-10": "PASS",
    "SX-TOOL-11": "PASS",
    "SX-TOOL-12": "INTENTIONAL-NONPARITY",
    "SX-TOOL-13": "INTENTIONAL-NONPARITY",
    "SX-TOOL-14": "INTENTIONAL-NONPARITY",
    "SX-PB-01": "PASS",
    "SX-PB-02": "PASS",
    "SX-PB-03": "PASS",
    "SX-PB-04": "PASS",
    "SX-PB-05": "INTENTIONAL-NONPARITY",
    "SX-PB-06": "INTENTIONAL-NONPARITY",
    "SX-PB-07": "INTENTIONAL-NONPARITY",
    "SX-PB-08": "INTENTIONAL-NONPARITY",
    "SX-PB-09": "INTENTIONAL-NONPARITY",
    "SX-PB-10": "PASS",
    "SX-PB-11": "PASS",
    "SX-PB-12": "PASS",
    "SX-PB-13": "PASS",
    "SX-LIFE-01": "PASS",
    "SX-LIFE-02": "PASS",
    "SX-LIFE-03": "PASS",
    "SX-LIFE-04": "PASS",
    "SX-OBS-01": "PASS",
}


def _matrix_rows(text: str) -> dict[str, list[str]]:
    rows: dict[str, list[str]] = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line.startswith("| SX-"):
            continue
        cells = [cell.strip() for cell in line.strip("|").split("|")]
        assert len(cells) == 5, f"invalid parity row: {line}"
        row_id = cells[0]
        assert row_id not in rows, f"duplicate parity row: {row_id}"
        rows[row_id] = cells
    return rows


def test_m7_parity_matrix_is_complete_and_has_only_final_dispositions() -> None:
    text = PARITY_DOC.read_text(encoding="utf-8")
    rows = _matrix_rows(text)
    assert set(rows) == set(EXPECTED_ROWS)
    for row_id, expected_status in EXPECTED_ROWS.items():
        assert rows[row_id][3] == expected_status
        assert rows[row_id][1]
        assert rows[row_id][2]
        assert rows[row_id][4]
    assert "UNKNOWN" not in text
    assert "TBD" not in text


def test_m7_parity_matrix_pins_observed_sentinelx_reference_snapshot() -> None:
    text = PARITY_DOC.read_text(encoding="utf-8")
    assert "sentinelx-cloud-core.service" in text
    assert "/etc/sentinelx/config.yaml" in text
    assert "149" in text
    assert "`/` with `rw`" in text
    assert "nginx, docker, sentinelx-cloud-core" in text
    assert all(name in text for name in REFERENCE_PLAYBOOKS)


def test_m7_parity_matrix_matches_current_public_tool_surface() -> None:
    source = (REPO / "hub" / "sentinel_bs_hub" / "mcp_server.py").read_text(encoding="utf-8")
    functions = {
        node.name: decorator
        for node in ast.walk(ast.parse(source))
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef))
        for decorator in node.decorator_list
        if isinstance(decorator, ast.Call)
        and isinstance(decorator.func, ast.Attribute)
        and isinstance(decorator.func.value, ast.Name)
        and decorator.func.value.id == "mcp"
        and decorator.func.attr == "tool"
    }
    assert set(functions) == {
        "hosts_list", "host_capabilities", "host_exec", "host_script_run",
        "host_read", "host_edit", "host_service", "host_git", "job_get", "audit_recent",
    }
    read_only = {"hosts_list", "host_capabilities", "host_read", "job_get", "audit_recent"}
    for name, decorator in functions.items():
        hints = [
            item.value
            for keyword in decorator.keywords
            if keyword.arg == "annotations" and isinstance(keyword.value, ast.Call)
            for item in keyword.value.keywords
            if item.arg == "readOnlyHint"
        ]
        assert bool(hints and isinstance(hints[0], ast.Constant) and hints[0].value is True) == (name in read_only)



def test_m7_intentional_nonparity_is_reflected_in_production_policy() -> None:
    profiles = []
    for path in sorted((REPO / "config" / "production").glob("*.yaml")):
        profiles.append(yaml.safe_load(path.read_text(encoding="utf-8")))
    assert len(profiles) == 4
    # Owner's Core v1 reset intentionally enables project scripts as the Agent user.
    assert all(profile["features"].get("script_run") is True for profile in profiles)
    assert all(
        not any(
            rule.get("path") == "/" and rule.get("access") == "rw"
            for rule in profile.get("file_ops", {}).get("paths", [])
        )
        for profile in profiles
    )
    broad_reference_commands = {
        "bash -lc",
        "sudo -i",
        "ssh",
        "scp",
        "sftp",
        "rsync",
        "wget",
        "apt",
        "apt-get",
    }
    configured_commands = {
        rule.get("command")
        for profile in profiles
        for rule in profile.get("allowed_commands", [])
        if isinstance(rule, dict)
    }
    assert configured_commands.isdisjoint(broad_reference_commands)
    assert all(set(profile.get("services", {})) == {"sentinel-agent"} for profile in profiles)
