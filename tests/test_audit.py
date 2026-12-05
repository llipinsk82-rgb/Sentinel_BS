from sentinel_bs_hub.audit import AuditEvent, AuditLog, redact_text, safe_args_summary
from sentinel_bs_hub.storage import SQLiteStorage


def _audit(tmp_path) -> AuditLog:
    storage = SQLiteStorage(tmp_path / "hub.db")
    storage.initialize()
    audit = AuditLog(storage)
    audit.initialize()
    return audit


def test_audit_is_append_only_and_filterable(tmp_path) -> None:
    audit = _audit(tmp_path)
    event = AuditEvent(
        timestamp="2026-09-12T22:00:00+00:00",
        actor="operator:test",
        host_id="host-1",
        operation="edit",
        args_summary={"path": "/safe/config", "mode": "write", "bytes": 3},
        job_id="job-1",
        result="success",
        duration_ms=12,
        correlation_id="corr-1",
    )
    audit.append(event)

    assert audit.recent(host_id="host-1") == [event]
    assert audit.recent(operation="edit") == [event]
    assert not hasattr(audit, "update")
    assert not hasattr(audit, "delete")


def test_safe_args_summary_never_contains_script_or_edit_content() -> None:
    secret = "password=UltraSecret123"
    script = safe_args_summary(
        "script_run", {"interpreter": "/usr/bin/python3", "content": secret}
    )
    edit = safe_args_summary(
        "edit",
        {"path": "/etc/demo.conf", "mode": "write", "content": secret, "old": "old-secret"},
    )

    assert secret not in str(script)
    assert secret not in str(edit)
    assert "old-secret" not in str(edit)
    assert script["interpreter"] == "python3"
    assert script["bytes"] == len(secret.encode())
    assert edit["path"] == "/etc/demo.conf"
    assert "sha256" in script and "sha256" in edit


def test_file_transfer_summary_records_paths_and_mode_without_invalid_marker() -> None:
    copy_summary = safe_args_summary(
        "edit",
        {
            "path": "/safe/source.bin",
            "mode": "copy",
            "destination": "/safe/copied.bin",
            "overwrite": False,
        },
    )
    move_summary = safe_args_summary(
        "edit",
        {
            "path": "/safe/copied.bin",
            "mode": "move",
            "destination": "/safe/moved.bin",
            "overwrite": False,
        },
    )

    assert copy_summary == {
        "path": "/safe/source.bin",
        "mode": "copy",
        "destination": "/safe/copied.bin",
        "overwrite": False,
    }
    assert move_summary["mode"] == "move"
    assert move_summary["destination"] == "/safe/moved.bin"
    assert "invalid" not in str(copy_summary)


def test_delete_summary_records_recovery_path_without_content() -> None:
    summary = safe_args_summary(
        "edit",
        {
            "path": "/safe/delete-me.bin",
            "mode": "delete",
            "backup_path": "/safe/recovery/delete-me.bin",
        },
    )
    assert summary == {
        "path": "/safe/delete-me.bin",
        "mode": "delete",
        "backup_path": "/safe/recovery/delete-me.bin",
    }


def test_metadata_summary_records_only_typed_mode_or_owner_fields() -> None:
    chmod_summary = safe_args_summary(
        "edit",
        {"path": "/safe/metadata", "mode": "chmod", "file_mode": "0600"},
    )
    chown_summary = safe_args_summary(
        "edit",
        {"path": "/safe/metadata", "mode": "chown", "uid": 1234, "gid": 2345},
    )

    assert chmod_summary == {
        "path": "/safe/metadata",
        "mode": "chmod",
        "file_mode": "0600",
    }
    assert chown_summary == {
        "path": "/safe/metadata",
        "mode": "chown",
        "uid": 1234,
        "gid": 2345,
    }


def test_upload_summary_never_stores_base64_payload() -> None:
    summary = safe_args_summary(
        "edit",
        {
            "path": "/safe/payload.bin",
            "mode": "upload",
            "content_base64": "AP9oZWxsbw==",
            "sha256": "a" * 64,
            "overwrite": False,
        },
    )
    assert summary == {
        "path": "/safe/payload.bin",
        "mode": "upload",
        "bytes": 7,
        "sha256": "fb27efcf0d93b82336b354a5a4b20a100f3a7f5372bdc0104fa561063105bffc",
        "overwrite": False,
    }
    assert "AP9oZWxsbw==" not in str(summary)


def test_exec_summary_hashes_full_argv_but_does_not_store_arguments() -> None:
    summary = safe_args_summary("exec", {"argv": ["curl", "-H", "Authorization: Bearer secret"]})
    assert summary["command"] == "curl"
    assert summary["argc"] == 3
    assert "secret" not in str(summary)
    assert len(summary["sha256"]) == 64


def test_redact_text_removes_common_secret_patterns_and_private_keys() -> None:
    raw = """password=hunter2
token: abc123
api_key = XYZ
Authorization: Bearer qwerty
-----BEGIN OPENSSH PRIVATE KEY-----
VERYSECRET
-----END OPENSSH PRIVATE KEY-----
normal=visible
"""
    redacted = redact_text(raw)

    for secret in ["hunter2", "abc123", "XYZ", "qwerty", "VERYSECRET"]:
        assert secret not in redacted
    assert "normal=visible" in redacted
    assert redact_text(redacted) == redacted


def test_lifecycle_update_summary_records_only_release_and_archive_hash() -> None:
    summary = safe_args_summary(
        "lifecycle_update",
        {
            "release_id": "a" * 40,
            "archive_sha256": "b" * 64,
            "unexpected_secret": "must-not-be-recorded",
        },
    )
    assert summary == {
        "release_id": "a" * 40,
        "archive_sha256": "b" * 64,
    }
    assert "must-not-be-recorded" not in str(summary)


def test_lifecycle_update_summary_preserves_local_verification_mode_only() -> None:
    summary = safe_args_summary(
        "lifecycle_update",
        {
            "release_id": "a" * 40,
            "archive_sha256": "b" * 64,
            "verification_mode": "local-v1",
            "download": {"ticket": "must-not-be-recorded"},
        },
    )
    assert summary == {
        "release_id": "a" * 40,
        "archive_sha256": "b" * 64,
        "verification_mode": "local-v1",
    }
    assert "ticket" not in str(summary)


def test_authority_rotation_audit_summary_allowlists_only_ids_and_generations() -> None:
    from sentinel_bs_hub.audit import safe_args_summary

    raw = {
        "rotation_id": "00000000-0000-4000-8000-000000000699",
        "expected_generation": 1,
        "target_generation": 2,
        "old_key_id": "ed25519-sha256:" + "11" * 32,
        "new_key_id": "ed25519-sha256:" + "22" * 32,
        "token": "aur1.secret",
        "signature": "secret-signature",
        "nonce": "secret-nonce",
        "public_key": "secret-public-key",
    }
    expected = {
        "rotation_id": raw["rotation_id"],
        "expected_generation": 1,
        "target_generation": 2,
        "old_key_id": raw["old_key_id"],
        "new_key_id": raw["new_key_id"],
    }
    for operation in (
        "trust_rotate_authority_stage",
        "trust_rotate_authority_activate",
        "trust_rotate_authority_promote",
        "trust_rotate_abort",
    ):
        assert safe_args_summary(operation, raw) == expected
