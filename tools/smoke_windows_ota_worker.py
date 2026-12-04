"""Native disposable-runner smoke of the independent LocalSystem OTA worker."""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import time
from uuid import uuid4

from sentinel_bs_agent.windows.lifecycle import _queue_task, _worker_text


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream,"sha256").hexdigest()


def main():
    if os.environ.get("GITHUB_ACTIONS")!="true" or os.environ.get("RUNNER_ENVIRONMENT")!="github-hosted" or os.name!="nt":
        raise SystemExit("Disposable Windows CI runner required")
    root,bundle,installer=map(Path,sys.argv[1:4])
    target=sys.argv[4]
    if root != Path(os.environ["ProgramData"])/"SentinelBS":
        raise SystemExit("unexpected fixture root")
    stage=Path(tempfile.mkdtemp(prefix=".ota-stage-smoke-",dir=root))
    raw=stage/"agent.zip"
    script=stage/"install_windows.ps1"
    shutil.copyfile(bundle,raw)
    shutil.copyfile(installer,script)
    nonce=uuid4().hex
    active=root/".ota-active"
    with active.open("x",encoding="ascii") as stream:
        stream.write(nonce)
    task="SentinelBS-OTA-"+nonce
    worker=stage/"run-upgrade.ps1"
    worker.write_text(_worker_text(stage,active,nonce,task,target,sha(raw),sha(script)),encoding="utf-8")
    _queue_task(worker,task)
    deadline=time.monotonic()+240
    while time.monotonic()<deadline:
        if not active.exists():
            state=json.loads((root/"install-state.json").read_text(encoding="utf-8-sig"))
            # Windows PowerShell redirected output is UTF-16LE; accept its BOM.
            data=(stage/"result.log").read_bytes()
            log=data.decode("utf-16" if data.startswith(b"\xff\xfe") else "utf-8-sig",errors="replace")
            if state["active"]["id"]!=target or "Upgrade complete" not in log:
                raise SystemExit("independent worker did not install exact target")
            if raw.exists() or script.exists() or (root/".ota-reconnect.json").exists():
                raise SystemExit("worker did not clean confirmed transaction")
            print("Independent native OTA worker, authenticated reconnect and cleanup: PASS")
            return
        time.sleep(1)
    raise SystemExit("independent OTA worker did not finish; preserved fixture evidence")


if __name__=="__main__":
    main()
