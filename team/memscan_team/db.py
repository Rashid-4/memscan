"""SQLite storage for the Team server.

One connection, guarded by a lock: the server is a small-team tool, and a single writer keeps every request
a serialisable transaction without connection pooling. WAL mode lets a backup or `sqlite3` shell read while
the server runs.
"""

from __future__ import annotations

import contextlib
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

SCHEMA_VERSION = 1

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK(role IN ('admin', 'reviewer', 'member')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT ''  -- the identity provider's own id for this person, once they have signed in
);

CREATE TABLE IF NOT EXISTS repos(
    id INTEGER PRIMARY KEY,
    slug TEXT NOT NULL UNIQUE,
    created TEXT NOT NULL,
    pushed TEXT,
    commit_sha TEXT NOT NULL DEFAULT '',
    branch TEXT NOT NULL DEFAULT '',
    gate TEXT NOT NULL DEFAULT 'unknown' CHECK(gate IN ('pass', 'fail', 'unknown')),
    health_score INTEGER,
    health_grade TEXT NOT NULL DEFAULT '',
    summary TEXT NOT NULL DEFAULT '{}'
);

-- Secrets are stored as SHA-256 hashes. They are long random strings, so a fast hash is enough.
CREATE TABLE IF NOT EXISTS tokens(
    id INTEGER PRIMARY KEY,
    kind TEXT NOT NULL CHECK(kind IN ('user', 'repo')),
    hash TEXT NOT NULL UNIQUE,
    user_id INTEGER REFERENCES users(id) ON DELETE CASCADE,
    repo_id INTEGER REFERENCES repos(id) ON DELETE CASCADE,
    label TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    last_used TEXT
);

CREATE TABLE IF NOT EXISTS sessions(
    hash TEXT PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    token_id INTEGER,  -- the sign-in key that opened it; revoking the key ends the session
    csrf TEXT NOT NULL,
    created REAL NOT NULL,
    expires REAL NOT NULL
);

-- What each repository's agents are told, as of its last push. Replaced whole on every push.
-- `body` is the text in the form it is shown in (credentials redacted, nothing invisible).
CREATE TABLE IF NOT EXISTS memories(
    id INTEGER PRIMARY KEY,
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    entry_id TEXT NOT NULL,
    fp TEXT NOT NULL,
    digest TEXT NOT NULL DEFAULT '',  -- of the exact text, so an unchanged memory is not processed again
    state TEXT NOT NULL,
    active INTEGER NOT NULL,
    type TEXT NOT NULL,
    body TEXT NOT NULL,
    paths TEXT NOT NULL DEFAULT '[]',
    agents TEXT NOT NULL DEFAULT '[]',
    author TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    approved_by TEXT NOT NULL DEFAULT '',
    approved TEXT NOT NULL DEFAULT '',
    expires TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS memories_repo ON memories(repo_id);
CREATE INDEX IF NOT EXISTS memories_fp ON memories(fp);

CREATE TABLE IF NOT EXISTS inventory(
    id INTEGER PRIMARY KEY,
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS inventory_repo ON inventory(repo_id);

-- Texts each repository has rejected or retired itself, by fingerprint, as of its last push.
CREATE TABLE IF NOT EXISTS dismissed(
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    fp TEXT NOT NULL,
    PRIMARY KEY(repo_id, fp)
) WITHOUT ROWID;

-- A proposal is either sent straight to the server ('direct') or is an entry waiting in a repository's
-- own inbox ('inbox'). One per text per repository: a decided text is not proposed again.
-- Ids are never reused, so '#12' in the audit log always means the same proposal.
CREATE TABLE IF NOT EXISTS proposals(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id INTEGER NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
    fp TEXT NOT NULL,
    digest TEXT NOT NULL DEFAULT '',  -- of everything a reviewer is shown; a decision applies only to that
    origin TEXT NOT NULL CHECK(origin IN ('direct', 'inbox')),
    entry_id TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL,
    type TEXT NOT NULL,
    paths TEXT NOT NULL DEFAULT '[]',
    agents TEXT NOT NULL DEFAULT '[]',
    tags TEXT NOT NULL DEFAULT '[]',
    supersedes TEXT NOT NULL DEFAULT '[]',
    expires TEXT NOT NULL DEFAULT '',
    evidence TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT '',
    session TEXT NOT NULL DEFAULT '',
    taken_from TEXT NOT NULL DEFAULT '',
    author TEXT NOT NULL DEFAULT '',
    authors TEXT NOT NULL DEFAULT '[]',  -- every address ever named as this text's author here
    proposed_by INTEGER REFERENCES users(id) ON DELETE SET NULL,
    created TEXT NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('open', 'approved', 'rejected', 'applied', 'merged', 'withdrawn')),
    findings TEXT NOT NULL DEFAULT '[]',
    blocked INTEGER NOT NULL DEFAULT 0,
    decided TEXT NOT NULL DEFAULT '',
    applied TEXT NOT NULL DEFAULT '',  -- when the repository carried the decision out
    note TEXT NOT NULL DEFAULT '',     -- why the repository could not carry it out, if it said so
    revived INTEGER NOT NULL DEFAULT 0, -- approved although the repository had rejected or retired the text
    UNIQUE(repo_id, fp)
);
CREATE INDEX IF NOT EXISTS proposals_status ON proposals(status);

CREATE TABLE IF NOT EXISTS reviews(
    id INTEGER PRIMARY KEY,
    proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL CHECK(verdict IN ('approve', 'reject')),
    comment TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    UNIQUE(proposal_id, user_id)
);

CREATE TABLE IF NOT EXISTS rules(
    id INTEGER PRIMARY KEY,
    repo TEXT NOT NULL DEFAULT '*',
    path TEXT NOT NULL DEFAULT '',
    reviewers TEXT NOT NULL DEFAULT '[]',
    min_approvals INTEGER NOT NULL DEFAULT 1,
    allow_self INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL
);

-- The audit log. Rows are only ever inserted.
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
"""


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self.conn.row_factory = sqlite3.Row
        with self.lock:
            self.conn.execute("PRAGMA journal_mode=WAL")
            self.conn.execute("PRAGMA foreign_keys=ON")
            self.conn.execute("PRAGMA synchronous=NORMAL")
            self.conn.executescript(_SCHEMA)
            found = self.one("SELECT value FROM meta WHERE key = 'schema'")
            if found is None:
                self.run("INSERT INTO meta(key, value) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
            elif int(found["value"]) > SCHEMA_VERSION:
                self.conn.close()
                raise RuntimeError(
                    f"{self.path} was written by a newer memscan Team (schema {found['value']}); upgrade the server"
                )

    def close(self) -> None:
        with self.lock, contextlib.suppress(sqlite3.Error):
            self.conn.close()

    @contextlib.contextmanager
    def tx(self) -> Iterator[None]:
        """One atomic change. Nested use joins the outer transaction."""
        with self.lock:
            if self.conn.in_transaction:
                yield
                return
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                yield
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self.conn.execute("COMMIT")

    def all(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> list[dict[str, Any]]:
        with self.lock:
            return [dict(row) for row in self.conn.execute(sql, params).fetchall()]

    def one(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> dict[str, Any] | None:
        with self.lock:
            row = self.conn.execute(sql, params).fetchone()
            return dict(row) if row is not None else None

    def run(self, sql: str, params: tuple[Any, ...] | list[Any] = ()) -> int:
        """Execute a statement and return the new row id (or the number of rows changed)."""
        with self.lock:
            cursor = self.conn.execute(sql, params)
            return (cursor.lastrowid or 0) if sql.lstrip()[:6].upper() == "INSERT" else cursor.rowcount

    def many(self, sql: str, rows: list[tuple[Any, ...]]) -> None:
        with self.lock:
            self.conn.executemany(sql, rows)
