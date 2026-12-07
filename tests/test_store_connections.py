import sqlite3

import pytest

from sentinel_ai.store import SentinelStore


def test_store_connection_context_closes_connection(tmp_path):
    store = SentinelStore(tmp_path / "connection-lifecycle.sqlite")

    with store._connect() as connection:
        assert connection.execute("SELECT 1").fetchone()[0] == 1

    with pytest.raises(sqlite3.ProgrammingError, match="closed"):
        connection.execute("SELECT 1")


def test_store_connection_context_rolls_back_on_error(tmp_path):
    store = SentinelStore(tmp_path / "connection-rollback.sqlite")

    with pytest.raises(RuntimeError, match="force rollback"):
        with store._connect() as connection:
            connection.execute(
                "INSERT INTO sentinel_settings (setting_key, value_json, updated_at) "
                "VALUES (?, ?, ?)",
                ("rollback-check", "true", "2026-12-07T00:00:00+00:00"),
            )
            raise RuntimeError("force rollback")

    with store._connect() as connection:
        row = connection.execute(
            "SELECT 1 FROM sentinel_settings WHERE setting_key = ?",
            ("rollback-check",),
        ).fetchone()
    assert row is None
