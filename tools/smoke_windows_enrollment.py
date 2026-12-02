"""Disposable CI enrollment fixture."""
import hashlib
import os
from pathlib import Path
import subprocess
import sys
from sentinel_bs_hub.enrollment import EnrollmentService
from sentinel_bs_hub.storage import SQLiteStorage


def main():
    if os.environ.get("GITHUB_ACTIONS") != "true" or os.environ.get("RUNNER_ENVIRONMENT") != "github-hosted":
        raise RuntimeError("Only a disposable GitHub-hosted runner may run this smoke")
    if len(sys.argv) not in {5, 6}:
        raise RuntimeError("usage: smoke_windows_enrollment.py DB INSTALLER BUNDLE URL [admin|monitoring]")
    db, installer, bundle, url = sys.argv[1:5]
    profile = sys.argv[5] if len(sys.argv) == 6 else "standard"
    if profile not in {"standard", "admin", "monitoring"}:
        raise RuntimeError("unknown smoke profile")
    if url != "http://127.0.0.1:28780":
        raise RuntimeError("Smoke requires the isolated loopback Hub")
    storage = SQLiteStorage(Path(db))
    storage.initialize()
    fixture = EnrollmentService(storage).create_token(ttl_seconds=600)
    with Path(bundle).open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    command = [str(powershell), "-NoProfile", "-NonInteractive", "-File", installer,
               "-Action", "Install", "-Bundle", bundle, "-SHA256", digest,
               "-HubUrl", url, "-EnrollmentFromStdin", "-AllowLoopbackHttp"]
    if profile == "admin":
        command.append("-Admin")
    elif profile == "monitoring":
        command.append("-Monitoring")
    subprocess.run(command, input=fixture + "\n", text=True, check=True, timeout=180)


if __name__ == "__main__":
    main()
