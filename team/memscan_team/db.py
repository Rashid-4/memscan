"""SQLite storage for the Team server.

One connection, guarded by a lock: the server is a small-team tool, and a single writer keeps every request
a serialisable transaction without connection pooling. WAL mode lets a backup or `sqlite3` shell read while
the server runs.
"""

from __future__ import annotations

import contextlib
import re
import sqlite3
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any

# 2: rule ids are never reused, and a proposal can be 'overridden' (rejected here, in effect in the repository).
# 3: each person has the repositories they may work in, an account can be disabled by single sign-on, and a
#    repository remembers that its missing pushes were reported.
SCHEMA_VERSION = 3


class SchemaError(RuntimeError):
    """The database cannot be used by this build: a newer build wrote it, or it could not be brought up to date."""


_PROPOSALS = """-- A proposal is either sent straight to the server ('direct') or is an entry waiting in a repository's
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
    status TEXT NOT NULL CHECK(
        status IN ('open', 'approved', 'rejected', 'applied', 'merged', 'withdrawn', 'overridden')
    ),
    findings TEXT NOT NULL DEFAULT '[]',
    blocked INTEGER NOT NULL DEFAULT 0,
    decided TEXT NOT NULL DEFAULT '',
    applied TEXT NOT NULL DEFAULT '',  -- when the repository carried the decision out
    note TEXT NOT NULL DEFAULT '',     -- why the repository could not carry it out, if it said so
    revived INTEGER NOT NULL DEFAULT 0, -- approved although the repository had rejected or retired the text
    UNIQUE(repo_id, fp)
);
"""

_RULES = """-- Ids are never reused, so 'rule 3' in the audit log always means the same rule.
CREATE TABLE IF NOT EXISTS rules(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo TEXT NOT NULL DEFAULT '*',
    path TEXT NOT NULL DEFAULT '',
    reviewers TEXT NOT NULL DEFAULT '[]',
    min_approvals INTEGER NOT NULL DEFAULT 1,
    allow_self INTEGER NOT NULL DEFAULT 0,
    note TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL
);
"""

_SCHEMA = """
CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT NOT NULL);

CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY,
    email TEXT NOT NULL UNIQUE COLLATE NOCASE,
    name TEXT NOT NULL DEFAULT '',
    role TEXT NOT NULL CHECK(role IN ('admin', 'reviewer', 'member')),
    disabled INTEGER NOT NULL DEFAULT 0,
    created TEXT NOT NULL,
    subject TEXT NOT NULL DEFAULT '',  -- the identity provider's own id for this person, once they have signed in
    repos TEXT NOT NULL DEFAULT '["*"]',  -- the repositories (name patterns) they may work in; administrators: all
    sso_disabled INTEGER NOT NULL DEFAULT 0  -- disabled because no group at the provider gives access, not by hand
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
    summary TEXT NOT NULL DEFAULT '{}',
    stale_alerted TEXT NOT NULL DEFAULT ''  -- when its missing pushes were reported; its next push clears this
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

{proposals}CREATE INDEX IF NOT EXISTS proposals_status ON proposals(status);

CREATE TABLE IF NOT EXISTS reviews(
    id INTEGER PRIMARY KEY,
    proposal_id INTEGER NOT NULL REFERENCES proposals(id) ON DELETE CASCADE,
    user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    verdict TEXT NOT NULL CHECK(verdict IN ('approve', 'reject')),
    comment TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    UNIQUE(proposal_id, user_id)
);

{rules}-- The audit log. Rows are only ever inserted.
CREATE TABLE IF NOT EXISTS events(
    id INTEGER PRIMARY KEY,
    at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    repo TEXT NOT NULL DEFAULT '',
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
""".replace("{proposals}", _PROPOSALS + "\n").replace("{rules}", _RULES + "\n\n")

_RULE_NUMBER = re.compile(r"rule (\d{1,12})\Z")


def _rebuild(conn: sqlite3.Connection, table: str, ddl: str) -> None:
    """Give an existing table the definition in `ddl`, keeping its rows and ids. SQLite cannot change a
    table's constraints in place, so the rows are copied into a new table that then takes its name."""
    columns = ", ".join(row[1] for row in conn.execute(f"PRAGMA table_info({table})"))
    conn.execute(ddl.replace(f"CREATE TABLE IF NOT EXISTS {table}(", f"CREATE TABLE {table}__new("))
    conn.execute(f"INSERT INTO {table}__new({columns}) SELECT {columns} FROM {table}")  # noqa: S608
    conn.execute(f"DROP TABLE {table}")
    conn.execute(f"ALTER TABLE {table}__new RENAME TO {table}")


def _never_reuse(conn: sqlite3.Connection, table: str, at_least: int) -> None:
    """Make the next id of an AUTOINCREMENT table larger than `at_least` and than any id it holds."""
    highest = conn.execute(f"SELECT COALESCE(MAX(id), 0) FROM {table}").fetchone()[0]  # noqa: S608  (fixed names)
    conn.execute("DELETE FROM sqlite_sequence WHERE name IN (?, ?)", (table, table + "__new"))
    conn.execute("INSERT INTO sqlite_sequence(name, seq) VALUES (?, ?)", (table, max(highest, at_least)))


def _to_2(conn: sqlite3.Connection) -> None:
    """Schema 1 to 2: rule ids are never reused, and proposals may be 'overridden'."""
    row = conn.execute("SELECT seq FROM sqlite_sequence WHERE name = 'proposals'").fetchone()
    proposals_seq = int(row[0]) if row else 0
    # The audit log remembers rules that are gone: their numbers must stay theirs.
    logged = [
        int(m.group(1))
        for (subject,) in conn.execute("SELECT subject FROM events WHERE action IN ('rule.added', 'rule.removed')")
        if (m := _RULE_NUMBER.match(subject or ""))
    ]
    _rebuild(conn, "rules", _RULES)
    _rebuild(conn, "proposals", _PROPOSALS)
    conn.execute("CREATE INDEX IF NOT EXISTS proposals_status ON proposals(status)")
    _never_reuse(conn, "rules", max(logged, default=0))
    _never_reuse(conn, "proposals", proposals_seq)


def _add_column(conn: sqlite3.Connection, table: str, column: str, definition: str) -> None:
    """Add a column to a table that does not have it yet. Rows keep everything they hold."""
    if column not in {row[1] for row in conn.execute(f"PRAGMA table_info({table})")}:
        conn.execute(f"ALTER TABLE {table} ADD COLUMN {column} {definition}")


def _to_3(conn: sqlite3.Connection) -> None:
    """Schema 2 to 3: who may work in which repositories, accounts disabled by single sign-on, and whether a
    repository's missing pushes were reported. Everyone starts with every repository, as before."""
    _add_column(conn, "users", "repos", "TEXT NOT NULL DEFAULT '[\"*\"]'")
    _add_column(conn, "users", "sso_disabled", "INTEGER NOT NULL DEFAULT 0")
    _add_column(conn, "repos", "stale_alerted", "TEXT NOT NULL DEFAULT ''")


_MIGRATIONS = {1: _to_2, 2: _to_3}


class Database:
    def __init__(self, path: Path | str):
        self.path = str(path)
        self.lock = threading.RLock()
        self.conn = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None, timeout=30)
        self.conn.row_factory = sqlite3.Row
        self.version = SCHEMA_VERSION
        self.upgraded_from: int | None = None  # the schema this file had before this build brought it up to date
        with self.lock:
            try:
                # The first statement is where a file that is not a database is found out: from here on,
                # a failure must not leave the connection open behind it.
                self.conn.execute("PRAGMA journal_mode=WAL")
                self.conn.execute("PRAGMA synchronous=NORMAL")
                self._prepare()
                self.conn.execute("PRAGMA foreign_keys=ON")
            except BaseException:
                self.conn.close()
                raise

    def _prepare(self) -> None:
        """Create the tables, or bring an older database up to this build's schema.

        Foreign keys are still off here: rebuilding a table drops the old one, which must not take the rows
        that refer to it along. Each step is one transaction, so a failed upgrade leaves the database as it
        was."""
        fresh = self.conn.execute("SELECT 1 FROM sqlite_master WHERE name = 'meta'").fetchone() is None
        if fresh:
            self.conn.executescript(_SCHEMA)
            self.conn.execute("INSERT INTO meta(key, value) VALUES ('schema', ?)", (str(SCHEMA_VERSION),))
            return
        found = self.conn.execute("SELECT value FROM meta WHERE key = 'schema'").fetchone()
        try:
            version = int(found[0]) if found is not None else 1
        except ValueError:
            raise SchemaError(f"{self.path} is not a memscan Team database this build can read") from None
        if version > SCHEMA_VERSION:
            raise SchemaError(
                f"{self.path} was written by a newer memscan Team (schema {version}; this build reads up to "
                f"{SCHEMA_VERSION}). Upgrade the server, or restore the backup taken before the upgrade"
            )
        if version < SCHEMA_VERSION:
            self.upgraded_from = version
        while version < SCHEMA_VERSION:
            step = _MIGRATIONS.get(version)
            if step is None:
                raise SchemaError(f"{self.path} has schema {version}, which this build cannot upgrade")
            self.conn.execute("BEGIN IMMEDIATE")
            try:
                step(self.conn)
                version += 1
                self.conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('schema', ?) "
                    "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                    (str(version),),
                )
                if self.conn.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    raise SchemaError(f"{self.path} could not be upgraded to schema {version}: rows would be orphaned")
            except BaseException:
                self.conn.execute("ROLLBACK")
                raise
            self.conn.execute("COMMIT")
        self.conn.executescript(_SCHEMA)  # anything a newer build added that needs no rebuild

    def close(self) -> None:
        """Fold the write-ahead log into the database file and close it, so that a stopped server leaves
        one file that is whole."""
        with self.lock, contextlib.suppress(sqlite3.Error):
            with contextlib.suppress(sqlite3.Error):
                # PASSIVE never waits: a command run beside a live server must not hang on it. With no
                # other connection open it moves everything, and closing then removes the log.
                self.conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
            self.conn.close()

    def writable(self) -> bool:
        """True if a change can be written right now: the disk is not full or read-only, and nothing else
        holds the database."""
        try:
            with self.tx():
                self.conn.execute(
                    "INSERT INTO meta(key, value) VALUES ('probe', '1') "
                    "ON CONFLICT(key) DO UPDATE SET value = CAST(value AS INTEGER) + 1"
                )
        except sqlite3.Error:
            return False
        return True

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
