from datetime import UTC, datetime

from sentinel_bs_hub.models import HostRecord, HostStatus
from sentinel_bs_hub.storage import SQLiteStorage


def test_storage_persists_and_reads_host(tmp_path) -> None:
    db = tmp_path / "hub.db"
    storage = SQLiteStorage(db)
    storage.initialize()
    now = datetime.now(UTC)
    host = HostRecord(
        host_id="host-1",
        hostname="os1.blackserv.eu",
        label="os1",
        agent_version="0.1.0",
        credential_hash="hash-only",
        status=HostStatus.OFFLINE,
        last_seen_at=now,
        capabilities=["ping"],
        capabilities_hash="caps-hash",
        config_revision=1,
    )

    storage.create_host(host)

    loaded = storage.get_host("host-1")
    assert loaded == host
    assert storage.list_hosts() == [host]


def test_storage_enables_wal_mode(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()

    assert storage.journal_mode() == "wal"


def test_storage_updates_runtime_and_status(tmp_path) -> None:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    first_seen = datetime(2026, 9, 12, 20, 0, tzinfo=UTC)
    storage.create_host(
        HostRecord(
            host_id="host-1",
            hostname="old.example",
            label=None,
            agent_version="0.1.0",
            credential_hash="hash-only",
            status=HostStatus.OFFLINE,
            last_seen_at=first_seen,
            capabilities=["ping"],
            capabilities_hash="old-hash",
            config_revision=1,
        )
    )
    seen = datetime(2026, 9, 12, 20, 5, tzinfo=UTC)

    storage.update_host_runtime(
        "host-1",
        hostname="os1.blackserv.eu",
        label="os1",
        agent_version="0.1.1",
        last_seen_at=seen,
        capabilities=["ping", "heartbeat"],
        capabilities_hash="new-hash",
        config_revision=2,
    )
    storage.set_host_status("host-1", HostStatus.ONLINE)

    loaded = storage.get_host("host-1")
    assert loaded is not None
    assert loaded.hostname == "os1.blackserv.eu"
    assert loaded.label == "os1"
    assert loaded.agent_version == "0.1.1"
    assert loaded.last_seen_at == seen
    assert loaded.capabilities == ["ping", "heartbeat"]
    assert loaded.capabilities_hash == "new-hash"
    assert loaded.config_revision == 2
    assert loaded.status is HostStatus.ONLINE
