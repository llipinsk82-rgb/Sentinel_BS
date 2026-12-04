import json
import pytest

from sentinel_bs_agent.windows import reconnect_guard as guard


@pytest.fixture
def context(tmp_path,monkeypatch):
    monkeypatch.setattr(guard,"managed_root",lambda config:tmp_path)
    monkeypatch.setattr(guard,"validate_local_windows_path",lambda path:None)
    monkeypatch.setattr(guard,"verify_admin_storage",lambda path:None)
    monkeypatch.setattr(guard,"running_windows_release",lambda:"a"*40)
    return tmp_path


def test_exact_running_release_acknowledgement(context):
    marker=context/".ota-reconnect.json"
    marker.write_text(json.dumps({"target":"b"*40,"nonce":"c"*32}))
    assert not guard.confirm_reconnect(context/"config.yaml")
    assert len(list(context.iterdir()))==1
    marker.write_text(json.dumps({"target":"a"*40,"nonce":"c"*32}))
    assert guard.confirm_reconnect(context/"config.yaml")
    ack=context/(".ota-reconnect-"+"c"*32+".ok")
    assert ack.read_text()=="c"*32+":"+"a"*40
    assert guard.confirm_reconnect(context/"config.yaml")
    assert len(list(context.iterdir()))==2


@pytest.mark.parametrize("record", [{"target":"a"*40,"nonce":"../../outside"}, {"target":"a"*40}, {"target":"a"*40,"nonce":"c"*32,"extra":1}])
def test_malformed_reconnect_guard_is_not_acknowledged(context,record):
    (context/".ota-reconnect.json").write_text(json.dumps(record))
    assert not guard.confirm_reconnect(context/"config.yaml")
    assert len(list(context.iterdir()))==1


def test_inaccessible_guard_does_not_disconnect(context,monkeypatch):
    (context/".ota-reconnect.json").write_text(json.dumps({"target":"a"*40,"nonce":"c"*32}))
    def denied(path):
        raise PermissionError("test")
    monkeypatch.setattr(guard,"verify_admin_storage",denied)
    assert not guard.confirm_reconnect(context/"config.yaml")
