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
    db, installer, bundle, url = sys.argv[1:]
    if url != "http://127.0.0.1:28780":
        raise RuntimeError("Smoke requires the isolated loopback Hub")
    storage = SQLiteStorage(Path(db))
    storage.initialize()
    fixture = EnrollmentService(storage).create_token(ttl_seconds=600)
    with Path(bundle).open("rb") as handle:
        digest = hashlib.file_digest(handle, "sha256").hexdigest()
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-File", installer,
                    "-Action", "Install", "-Bundle", bundle, "-SHA256", digest,
                    "-HubUrl", url, "-EnrollmentFromStdin", "-AllowLoopbackHttp"],
                   input=fixture + "\n", text=True, check=True, timeout=180)


if __name__ == "__main__":
    main()
