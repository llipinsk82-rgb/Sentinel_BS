from pathlib import Path
import os
import subprocess

import pytest

from sentinel_bs_agent import rollback_guard as guard
from sentinel_bs_agent.lifecycle_update import LifecycleUpdateError

PREVIOUS = "a"*40
TARGET = "b"*40


@pytest.fixture
def context(tmp_path, monkeypatch):
    state = tmp_path/"guard.json"
    selected = [PREVIOUS]
    calls = []
    monkeypatch.setattr(guard,"_ROOT_UID",os.geteuid())
    monkeypatch.setattr(guard,"running_release_id",lambda:PREVIOUS)
    monkeypatch.setattr(guard,"current_release_id",lambda:selected[0])
    monkeypatch.setattr(guard,"_verify_previous",lambda previous:calls.append(("verify",previous)))
    monkeypatch.setattr(guard,"_schedule",lambda data:calls.append(("schedule",dict(data))))
    def rollback(data):
        calls.append(("rollback",dict(data)))
        selected[0] = PREVIOUS
    monkeypatch.setattr(guard,"_rollback",rollback)
    return state,selected,calls


def test_guard_arms_once_and_confirms_only_selected_target(context):
    state,selected,calls=context
    nonce=guard.arm(TARGET,state=state)
    assert state.stat().st_mode & 0o777 == 0o600
    assert [c[0] for c in calls]==["verify","schedule"]
    with pytest.raises(LifecycleUpdateError,match="pending"):
        guard.arm("c"*40,state=state)
    assert not guard.confirm(TARGET,state=state)
    selected[0]=TARGET
    assert not guard.confirm(PREVIOUS,state=state)
    assert state.exists()
    assert guard.confirm(TARGET,state=state)
    assert not state.exists()
    assert guard.expire(nonce,state=state)=="no_pending_update"
    assert not any(c[0]=="rollback" for c in calls)


def test_expired_unconfirmed_target_rolls_back_exact_previous(context):
    state,selected,calls=context
    nonce=guard.arm(TARGET,state=state)
    selected[0]=TARGET
    assert guard.expire("c"*32,state=state)=="no_pending_update"
    assert state.exists()
    assert guard.expire(nonce,state=state)=="rolled_back"
    assert calls[-1][1]=={"previous":PREVIOUS,"target":TARGET,"nonce":nonce}
    assert selected[0]==PREVIOUS and not state.exists()


def test_unselected_failure_disarms_and_changed_selection_is_not_overwritten(context):
    state,selected,calls=context
    nonce=guard.arm(TARGET,state=state)
    guard.abort_unselected(nonce,state=state)
    assert not state.exists()
    nonce=guard.arm(TARGET,state=state)
    selected[0]="c"*40
    with pytest.raises(LifecycleUpdateError,match="selection_changed"):
        guard.expire(nonce,state=state)
    assert state.exists() and selected[0]=="c"*40
    assert not any(c[0]=="rollback" for c in calls)


def test_timer_failure_prevents_install(context,monkeypatch):
    state,selected,calls=context
    def fail(data):
        raise subprocess.CalledProcessError(1,["systemd-run"])
    monkeypatch.setattr(guard,"_schedule",fail)
    with pytest.raises(LifecycleUpdateError,match="unavailable"):
        guard.arm(TARGET,state=state)
    assert not state.exists()


def test_rollback_failure_retains_guard(context,monkeypatch):
    state,selected,calls=context
    nonce=guard.arm(TARGET,state=state)
    selected[0]=TARGET
    def fail(data):
        raise subprocess.CalledProcessError(1,["installer"])
    monkeypatch.setattr(guard,"_rollback",fail)
    with pytest.raises(subprocess.CalledProcessError):
        guard.expire(nonce,state=state)
    assert state.exists() and selected[0]==TARGET


def test_symlink_and_unsafe_permissions_rejected(context):
    state,selected,calls=context
    other=state.with_name("other")
    other.write_text("untouched")
    state.symlink_to(other)
    with pytest.raises((OSError,LifecycleUpdateError)):
        guard.arm(TARGET,state=state)
    assert other.read_text()=="untouched"
    state.unlink()
    nonce=guard.arm(TARGET,state=state)
    state.chmod(0o666)
    with pytest.raises(LifecycleUpdateError,match="invalid"):
        guard.expire(nonce,state=state)


def test_timer_command_uses_independent_previous_release_runtime(monkeypatch):
    calls=[]
    monkeypatch.setattr(guard,"_command",lambda *argv:calls.append(argv))
    data={"previous":PREVIOUS,"target":TARGET,"nonce":"c"*32}
    guard._schedule(data)
    assert calls[0][0]=="systemd-run"
    assert "--on-active=540s" in calls[0]
    assert str(guard.RELEASES/PREVIOUS/"venv/bin/python") in calls[0]
    assert calls[0][-2:]==("--expire",data["nonce"])


def test_official_rollback_revalidates_target_and_cleans_exact_handoff(tmp_path,monkeypatch):
    marker=tmp_path/"handoff"
    marker.write_text(TARGET+"\n")
    marker.chmod(0o640)
    monkeypatch.setattr(guard,"HANDOFF",marker)
    monkeypatch.setattr(guard,"_ROOT_UID",os.geteuid())
    selected=[TARGET]
    monkeypatch.setattr(guard,"current_release_id",lambda:selected[0])
    calls=[]
    def command(*args):
        calls.append(args)
        if "rollback" in args:
            assert args[-4:]==("agent","--release-id",PREVIOUS,"--no-systemctl")
            selected[0]=PREVIOUS
        if args[:2]==("systemctl","restart"):
            assert not marker.exists()
    monkeypatch.setattr(guard,"_command",command)
    guard._rollback({"previous":PREVIOUS,"target":TARGET,"nonce":"c"*32})
    assert selected[0]==PREVIOUS
    assert calls[-3:]==[("systemctl","daemon-reload"),("systemctl","restart","sentinel-bs-agent.service"),
                       ("systemctl","stop","--no-block","sentinel-bs-privileged.service")]


def test_rollback_refuses_unknown_handoff_marker(tmp_path,monkeypatch):
    marker=tmp_path/"handoff"
    marker.write_text("c"*40+"\n")
    monkeypatch.setattr(guard,"HANDOFF",marker)
    monkeypatch.setattr(guard,"_ROOT_UID",os.geteuid())
    monkeypatch.setattr(guard,"_command",lambda *args:pytest.fail("must not execute"))
    with pytest.raises(LifecycleUpdateError,match="handoff_mismatch"):
        guard._rollback({"previous":PREVIOUS,"target":TARGET,"nonce":"c"*32})
    assert marker.read_text()=="c"*40+"\n"
