import sqlite3

from sentinel_bs_hub.main import main


def test_token_create_prints_token_once_and_db_keeps_only_hash(tmp_path, capsys) -> None:
    db = tmp_path / "hub.db"

    main(["token", "create", "--db", str(db), "--ttl", "600"])

    token = capsys.readouterr().out.strip()
    assert token
    assert " " not in token
    with sqlite3.connect(db) as connection:
        rows = connection.execute(
            "SELECT token_hash, expires_at, consumed_at FROM enrollment_tokens"
        ).fetchall()
    assert len(rows) == 1
    assert rows[0][0] != token
    assert rows[0][2] is None
