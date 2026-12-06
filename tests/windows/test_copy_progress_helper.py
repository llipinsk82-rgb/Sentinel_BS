from __future__ import annotations

import json
import os
from pathlib import Path
import subprocess

import pytest

from sentinel_bs_agent.progress import LiveJobProgress


@pytest.mark.parametrize("switch", ["/S", "/E", "/MIR", "/LEV:2", "/MT:8", "/L"])
def test_robocopy_ambiguous_options_do_not_report_whole_job_bytes(switch):
    progress = LiveJobProgress()
    progress.feed(
        "stdout",
        (
            "ROBOCOPY :: Robust File Copy for Windows\r\n"
            "Files : one.bin\r\n"
            f"Options : /BYTES /TEE {switch}\r\n"
            "New File 1000000 one.bin\r\n"
            "50.0%\r"
        ).encode(),
        now=10,
    )
    state = progress.snapshot(execution_ms=1)
    for key in ("percent", "bytes_done", "bytes_total", "speed_bps", "eta_seconds"):
        assert state[key] is None


pytestmark = pytest.mark.skipif(os.name != "nt", reason="Windows PowerShell copy integration")


def run_copy(source, destination):
    script = Path(__file__).resolve().parents[2] / "tools" / "copy_windows_progress.ps1"
    return subprocess.run(
        ["powershell.exe", "-NoProfile", "-NonInteractive", "-File", str(script),
         "-Source", str(source), "-Destination", str(destination)],
        capture_output=True, text=True, timeout=30,
    )


def markers(result):
    prefix = "@@SENTINEL_PROGRESS "
    return [json.loads(line[len(prefix):]) for line in result.stdout.splitlines() if line.startswith(prefix)]


def test_tree_copy_preserves_bytes_and_empty_directories(tmp_path):
    src, dst = tmp_path / "source", tmp_path / "destination"
    (src / "nested" / "empty").mkdir(parents=True)
    (src / "one.bin").write_bytes(b"abc")
    (src / "nested" / "two.bin").write_bytes(b"12345")
    (src / "nested" / "zero.bin").touch()
    result = run_copy(src, dst)
    assert result.returncode == 0, result.stderr
    assert (dst / "one.bin").read_bytes() == b"abc"
    assert (dst / "nested" / "two.bin").read_bytes() == b"12345"
    assert (dst / "nested" / "zero.bin").stat().st_size == 0
    assert (dst / "nested" / "empty").is_dir()
    frames = markers(result)
    assert frames[0]["bytes_done"] == 0
    assert frames[-1]["bytes_done"] == 8
    assert frames[-1]["bytes_total"] == 8
    assert frames[-1]["eta_seconds"] == 0
    assert all(f["bytes_total"] == 8 for f in frames)
    assert [f["bytes_done"] for f in frames] == sorted(f["bytes_done"] for f in frames)


def test_tree_copy_refuses_existing_destination(tmp_path):
    src, dst = tmp_path / "source", tmp_path / "destination"
    src.mkdir()
    dst.mkdir()
    (src / "same").write_bytes(b"new")
    (dst / "same").write_bytes(b"old")
    result = run_copy(src, dst)
    assert result.returncode != 0
    assert (dst / "same").read_bytes() == b"old"


def test_tree_copy_refuses_overlap(tmp_path):
    src = tmp_path / "source"
    src.mkdir()
    dst = src / "new"
    result = run_copy(src, dst)
    assert result.returncode != 0
    assert not dst.exists()


def test_empty_tree_reports_completed(tmp_path):
    src, dst = tmp_path / "source", tmp_path / "destination"
    src.mkdir()
    result = run_copy(src, dst)
    assert result.returncode == 0, result.stderr
    assert markers(result)[-1]["percent"] == 100
    assert markers(result)[-1]["bytes_total"] == 0
