"""SQLite persistence for SENTINEL incident cases, rules, IOCs and authorised flow intake."""

import json
import os
import sqlite3
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import uuid4


class SentinelStore:
    """Local persistence for the single-workspace portfolio demonstration."""

    def __init__(self, database_path: str | Path | None = None) -> None:
        configured = database_path or os.getenv("SENTINEL_DB_PATH", "data/sentinel_ai.db")
        self.path = Path(configured)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as connection:
            connection.execute(
                """CREATE TABLE IF NOT EXISTS incident_cases (
                    incident_id TEXT PRIMARY KEY, status TEXT NOT NULL,
                    owner TEXT NOT NULL, updated_at TEXT NOT NULL)"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS incident_notes (
                    note_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL,
                    author TEXT NOT NULL, body TEXT NOT NULL, created_at TEXT NOT NULL)"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_incident_notes_case ON incident_notes(incident_id, created_at)"
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS detection_rules (
                    rule_id TEXT PRIMARY KEY, name TEXT NOT NULL, feature TEXT NOT NULL,
                    operator TEXT NOT NULL, value_json TEXT NOT NULL,
                    enabled INTEGER NOT NULL, created_at TEXT NOT NULL)"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS custom_iocs (
                    ioc_id TEXT PRIMARY KEY, indicator TEXT NOT NULL UNIQUE,
                    category TEXT NOT NULL, confidence REAL NOT NULL,
                    enabled INTEGER NOT NULL, created_at TEXT NOT NULL)"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS sentinel_settings (
                    setting_key TEXT PRIMARY KEY, value_json TEXT NOT NULL,
                    updated_at TEXT NOT NULL)"""
            )
            connection.execute(
                """CREATE TABLE IF NOT EXISTS ingested_events (
                    event_id TEXT PRIMARY KEY, received_at TEXT NOT NULL,
                    payload_json TEXT NOT NULL)"""
            )
            connection.execute(
                "CREATE INDEX IF NOT EXISTS idx_ingested_events_received ON ingested_events(received_at)"
            )

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        """Yield a transactional SQLite connection and always close it."""
        connection = sqlite3.connect(self.path, timeout=20)
        connection.row_factory = sqlite3.Row
        try:
            yield connection
            connection.commit()
        except BaseException:
            connection.rollback()
            raise
        finally:
            connection.close()

    @staticmethod
    def _now() -> str:
        return datetime.now(UTC).isoformat()

    @staticmethod
    def _json_default(value: Any) -> Any:
        if hasattr(value, "item"):
            return value.item()
        if hasattr(value, "isoformat"):
            return value.isoformat()
        return str(value)

    def get_threshold(self) -> float:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT value_json FROM sentinel_settings WHERE setting_key = 'alert_threshold'"
            ).fetchone()
        return float(json.loads(row["value_json"])) if row else 0.58

    def set_threshold(self, threshold: float) -> None:
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO sentinel_settings (setting_key, value_json, updated_at)
                VALUES ('alert_threshold', ?, ?)
                ON CONFLICT(setting_key) DO UPDATE SET
                    value_json = excluded.value_json, updated_at = excluded.updated_at""",
                (json.dumps(float(threshold)), self._now()),
            )

    def list_rules(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM detection_rules"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY created_at, name"
        with self._connect() as connection:
            rows = connection.execute(query).fetchall()
        return [
            {
                "rule_id": row["rule_id"], "name": row["name"], "feature": row["feature"],
                "operator": row["operator"], "value": json.loads(row["value_json"]),
                "enabled": bool(row["enabled"]), "created_at": row["created_at"],
            }
            for row in rows
        ]

    def create_rule(self, rule: dict[str, Any]) -> dict[str, Any]:
        record = {"rule_id": str(uuid4()), **rule, "created_at": self._now()}
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO detection_rules
                (rule_id, name, feature, operator, value_json, enabled, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)""",
                (
                    record["rule_id"], record["name"], record["feature"], record["operator"],
                    json.dumps(record["value"], default=self._json_default),
                    int(record["enabled"]), record["created_at"],
                ),
            )
        return record

    def set_rule_enabled(self, rule_id: str, enabled: bool) -> bool:
        with self._connect() as connection:
            cursor = connection.execute(
                "UPDATE detection_rules SET enabled = ? WHERE rule_id = ?",
                (int(enabled), rule_id),
            )
        return cursor.rowcount > 0

    def delete_rule(self, rule_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM detection_rules WHERE rule_id = ?", (rule_id,))
        return cursor.rowcount > 0

    def list_iocs(self, enabled_only: bool = False) -> list[dict[str, Any]]:
        query = "SELECT * FROM custom_iocs"
        if enabled_only:
            query += " WHERE enabled = 1"
        query += " ORDER BY created_at DESC"
        with self._connect() as connection:
            rows = connection.execute(query).fetchall()
        return [
            {
                "ioc_id": row["ioc_id"], "indicator": row["indicator"],
                "indicator_type": "IPv6" if ":" in row["indicator"] else "IPv4",
                "category": row["category"], "confidence": float(row["confidence"]),
                "enabled": bool(row["enabled"]), "created_at": row["created_at"],
                "feed_name": "ANALYST-MANAGED", "is_custom": True,
            }
            for row in rows
        ]

    def list_ioc_indicators(self) -> list[str]:
        return [item["indicator"] for item in self.list_iocs(enabled_only=True)]

    def create_ioc(self, indicator: str, category: str, confidence: float) -> dict[str, Any]:
        record = {
            "ioc_id": str(uuid4()), "indicator": indicator,
            "indicator_type": "IPv6" if ":" in indicator else "IPv4",
            "category": category, "confidence": float(confidence), "enabled": True,
            "created_at": self._now(), "feed_name": "ANALYST-MANAGED", "is_custom": True,
        }
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO custom_iocs
                (ioc_id, indicator, category, confidence, enabled, created_at)
                VALUES (?, ?, ?, ?, 1, ?)""",
                (record["ioc_id"], indicator, category, confidence, record["created_at"]),
            )
        return record

    def delete_ioc(self, ioc_id: str) -> bool:
        with self._connect() as connection:
            cursor = connection.execute("DELETE FROM custom_iocs WHERE ioc_id = ?", (ioc_id,))
        return cursor.rowcount > 0

    def get_case(self, incident_id: str) -> dict[str, Any] | None:
        with self._connect() as connection:
            row = connection.execute(
                "SELECT * FROM incident_cases WHERE incident_id = ?", (incident_id,)
            ).fetchone()
        return dict(row) if row else None

    def update_case(self, incident_id: str, status: str, owner: str) -> dict[str, Any]:
        updated_at = self._now()
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO incident_cases (incident_id, status, owner, updated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(incident_id) DO UPDATE SET status = excluded.status,
                    owner = excluded.owner, updated_at = excluded.updated_at""",
                (incident_id, status, owner, updated_at),
            )
        return {"incident_id": incident_id, "status": status, "owner": owner, "updated_at": updated_at}

    def add_note(self, incident_id: str, author: str, body: str) -> dict[str, Any]:
        note = {
            "note_id": str(uuid4()), "incident_id": incident_id,
            "author": author, "body": body, "created_at": self._now(),
        }
        with self._connect() as connection:
            connection.execute(
                """INSERT INTO incident_notes (note_id, incident_id, author, body, created_at)
                VALUES (?, ?, ?, ?, ?)""",
                (note["note_id"], incident_id, author, body, note["created_at"]),
            )
        return note

    def list_notes(self, incident_id: str) -> list[dict[str, Any]]:
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT note_id, incident_id, author, body, created_at
                FROM incident_notes WHERE incident_id = ? ORDER BY created_at DESC""",
                (incident_id,),
            ).fetchall()
        return [dict(row) for row in rows]

    def save_ingested_events(self, records: list[dict[str, Any]]) -> None:
        received_at = self._now()
        with self._connect() as connection:
            connection.executemany(
                """INSERT OR REPLACE INTO ingested_events (event_id, received_at, payload_json)
                VALUES (?, ?, ?)""",
                [
                    (
                        record["event_id"], received_at,
                        json.dumps(record, default=self._json_default),
                    )
                    for record in records
                ],
            )

    def list_ingested_events(self, limit: int = 5000) -> list[dict[str, Any]]:
        safe_limit = max(1, min(int(limit), 10000))
        with self._connect() as connection:
            rows = connection.execute(
                """SELECT payload_json FROM ingested_events
                ORDER BY received_at DESC LIMIT ?""",
                (safe_limit,),
            ).fetchall()
        return [json.loads(row["payload_json"]) for row in rows]
