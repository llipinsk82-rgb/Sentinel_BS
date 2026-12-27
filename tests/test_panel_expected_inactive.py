from sentinel_bs_hub.panel.views import _expected_inactive_service, _host_warnings
from datetime import UTC, datetime


def test_expected_inactive_is_scoped_and_failed_still_warns(monkeypatch):
    monkeypatch.setenv("SENTINEL_BS_EXPECTED_INACTIVE_SERVICES", '{"host-a":["certbot"]}')
    now = datetime.now(UTC)
    host = {
        "host_id": "host-a",
        "status": "online",
        "telemetry_updated_at": now,
        "telemetry": {"service_health": {"services": [{"name": "certbot", "state": "inactive"}]}},
    }
    assert _host_warnings(host, now=now, package=None) == ()
    host["telemetry"]["service_health"]["services"][0]["state"] = "failed"
    assert _host_warnings(host, now=now, package=None) == ("Service certbot is failed",)
    host["host_id"] = "host-b"
    host["telemetry"]["service_health"]["services"][0]["state"] = "inactive"
    assert _host_warnings(host, now=now, package=None) == ("Service certbot is inactive",)


def test_invalid_expectations_do_not_hide_warnings(monkeypatch):
    monkeypatch.setenv("SENTINEL_BS_EXPECTED_INACTIVE_SERVICES", "invalid")
    assert not _expected_inactive_service({"host_id": "host-a"}, "certbot")
