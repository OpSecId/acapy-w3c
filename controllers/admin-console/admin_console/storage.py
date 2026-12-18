"""The console's own records, in one SQLite file.

- ``records``: the index of the agent's records (see ``index``), by tenant,
  kind and id.
- ``interactions``: the interaction URLs the console made (VCALM 3.7).
- ``callbacks``: the exchange step callbacks it received (VCALM 3.6.8).
- ``sessions``: did:key sessions of the page (see ``auth``).

SQLite calls are short and local, so they run on the event loop.
"""

import json
import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS records (
    tenant TEXT NOT NULL,
    kind TEXT NOT NULL,
    parent TEXT NOT NULL DEFAULT '',
    id TEXT NOT NULL,
    url TEXT,
    summary TEXT NOT NULL,
    seen REAL NOT NULL,
    PRIMARY KEY (tenant, kind, parent, id)
);
CREATE TABLE IF NOT EXISTS interactions (
    id TEXT PRIMARY KEY,
    tenant TEXT NOT NULL,
    exchange TEXT NOT NULL,
    workflow_id TEXT NOT NULL,
    exchange_id TEXT NOT NULL,
    created REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS callbacks (
    id TEXT NOT NULL,
    received REAL NOT NULL,
    event TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS sessions (
    name TEXT PRIMARY KEY,
    record TEXT NOT NULL,
    expires REAL NOT NULL
);
"""

DELETE_KIND = "DELETE FROM records WHERE tenant = ? AND kind = ? AND parent = ?"


class Storage:
    """The console's SQLite file."""

    def __init__(self, path: str):
        """Open (and create) the file; ``:memory:`` for a throwaway one."""
        self.db = sqlite3.connect(path)
        self.db.row_factory = sqlite3.Row
        self.db.executescript(SCHEMA)
        self.db.commit()

    def close(self) -> None:
        """Close the file."""
        self.db.close()

    # Index

    def replace_records(
        self, tenant: str, kind: str, rows: list[dict], parent: str = ""
    ) -> None:
        """Make the index of one kind (and parent) exactly these records.

        Each row has ``id``, ``url`` and ``summary``. Records the agent no
        longer lists are dropped.
        """
        now = time.time()
        with self.db:
            self.db.execute(DELETE_KIND, (tenant, kind, parent))
            self.db.executemany(
                "INSERT OR REPLACE INTO records VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        tenant,
                        kind,
                        parent,
                        row["id"],
                        row.get("url"),
                        json.dumps(row["summary"]),
                        now,
                    )
                    for row in rows
                ],
            )

    def drop_parents_except(self, tenant: str, kind: str, parents: set[str]) -> None:
        """Drop records of a kind whose parent is not one of these."""
        with self.db:
            rows = self.db.execute(
                "SELECT DISTINCT parent FROM records WHERE tenant = ? AND kind = ?",
                (tenant, kind),
            ).fetchall()
            for row in rows:
                if row["parent"] not in parents:
                    self.db.execute(DELETE_KIND, (tenant, kind, row["parent"]))

    def records(self, tenant: str, kind: str, parent: str | None = None) -> list[dict]:
        """The summaries of a kind, in the order the agent listed them."""
        query = "SELECT summary FROM records WHERE tenant = ? AND kind = ?"
        args: list = [tenant, kind]
        if parent is not None:
            query += " AND parent = ?"
            args.append(parent)
        return [
            json.loads(row["summary"])
            for row in self.db.execute(query + " ORDER BY rowid", args)
        ]

    def record(self, tenant: str, kind: str, record_id: str) -> dict | None:
        """One summary, or None."""
        row = self.db.execute(
            "SELECT summary FROM records WHERE tenant = ? AND kind = ? AND id = ?",
            (tenant, kind, record_id),
        ).fetchone()
        return json.loads(row["summary"]) if row else None

    def count(self, tenant: str, kind: str, parent: str) -> int:
        """How many records of a kind a parent has."""
        return self.db.execute(
            "SELECT COUNT(*) FROM records WHERE tenant = ? AND kind = ? AND parent = ?",
            (tenant, kind, parent),
        ).fetchone()[0]

    # Interactions

    def add_interaction(self, record: dict) -> None:
        """Keep an interaction."""
        with self.db:
            self.db.execute(
                "INSERT INTO interactions VALUES (?, ?, ?, ?, ?, ?)",
                (
                    record["id"],
                    record["tenant"],
                    record["exchange"],
                    record["workflowId"],
                    record["exchangeId"],
                    record["created"],
                ),
            )

    def interaction(self, interaction_id: str) -> dict | None:
        """An interaction, or None."""
        row = self.db.execute(
            "SELECT * FROM interactions WHERE id = ?", (interaction_id,)
        ).fetchone()
        return _interaction(row) if row else None

    def interactions(self, tenant: str) -> list[dict]:
        """A tenant's interactions, newest first."""
        rows = self.db.execute(
            "SELECT * FROM interactions WHERE tenant = ? ORDER BY created DESC, id",
            (tenant,),
        )
        return [_interaction(row) for row in rows]

    # Callbacks

    def add_callback(self, callback_id: str, event: dict) -> None:
        """Keep a received callback event."""
        with self.db:
            self.db.execute(
                "INSERT INTO callbacks VALUES (?, ?, ?)",
                (callback_id, time.time(), json.dumps(event)),
            )

    def callbacks(self, callback_id: str) -> list[dict]:
        """The events received for a callback id, oldest first."""
        rows = self.db.execute(
            "SELECT event FROM callbacks WHERE id = ? ORDER BY received, rowid",
            (callback_id,),
        )
        return [json.loads(row["event"]) for row in rows]

    # Sessions

    def put_session(self, name: str, record: dict) -> None:
        """Insert or replace a session."""
        with self.db:
            self.db.execute(
                "INSERT OR REPLACE INTO sessions VALUES (?, ?, ?)",
                (name, json.dumps(record), record["expires"]),
            )

    def session(self, name: str) -> dict | None:
        """A session that has not expired, or None."""
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE expires <= ?", (time.time(),))
        row = self.db.execute(
            "SELECT record FROM sessions WHERE name = ?", (name,)
        ).fetchone()
        return json.loads(row["record"]) if row else None

    def delete_session(self, name: str) -> None:
        """Remove a session."""
        with self.db:
            self.db.execute("DELETE FROM sessions WHERE name = ?", (name,))


def _interaction(row) -> dict:
    return {
        "id": row["id"],
        "tenant": row["tenant"],
        "exchange": row["exchange"],
        "workflowId": row["workflow_id"],
        "exchangeId": row["exchange_id"],
        "created": row["created"],
    }
