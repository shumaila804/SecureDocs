"""Database layer (SQLite). Every query in the secure build is parameterised."""
import sqlite3
from contextlib import contextmanager
from flask import g, current_app

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 username TEXT UNIQUE NOT NULL,
 pw_hash TEXT NOT NULL,
 role TEXT NOT NULL CHECK(role IN ('user','manager','auditor','admin')),
 totp_enc BLOB NOT NULL,
 active INTEGER NOT NULL DEFAULT 1,
 failed INTEGER NOT NULL DEFAULT 0,
 locked_until TEXT,
 last_totp INTEGER NOT NULL DEFAULT 0,
 mfa_confirmed INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS documents(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 owner_id INTEGER NOT NULL REFERENCES users(id),
 title TEXT NOT NULL, description TEXT NOT NULL DEFAULT '',
 folder TEXT NOT NULL DEFAULT 'General',
 current_version INTEGER NOT NULL DEFAULT 1,
 deleted_at TEXT, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS versions(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 doc_id INTEGER NOT NULL REFERENCES documents(id),
 version_no INTEGER NOT NULL, orig_name TEXT NOT NULL, stored_name TEXT NOT NULL,
 size INTEGER NOT NULL, sha256 TEXT NOT NULL, wrapped_dek BLOB NOT NULL,
 uploaded_by INTEGER NOT NULL, created_at TEXT NOT NULL,
 UNIQUE(doc_id, version_no));
CREATE TABLE IF NOT EXISTS acl(
 doc_id INTEGER NOT NULL REFERENCES documents(id),
 user_id INTEGER NOT NULL REFERENCES users(id),
 can_view INTEGER NOT NULL DEFAULT 0, can_download INTEGER NOT NULL DEFAULT 0,
 can_edit INTEGER NOT NULL DEFAULT 0, can_share INTEGER NOT NULL DEFAULT 0,
 PRIMARY KEY(doc_id, user_id));
CREATE TABLE IF NOT EXISTS shares(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 doc_id INTEGER NOT NULL REFERENCES documents(id),
 token_hash TEXT UNIQUE NOT NULL, expires_at TEXT NOT NULL,
 revoked INTEGER NOT NULL DEFAULT 0, created_by INTEGER NOT NULL, created_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS audit(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 ts TEXT NOT NULL, user_id INTEGER, username TEXT,
 action TEXT NOT NULL, target TEXT, outcome TEXT NOT NULL, ip TEXT,
 prev_hash TEXT NOT NULL, hash TEXT NOT NULL);
"""


def connect(path):
    con = sqlite3.connect(path, isolation_level=None, timeout=10)  # manual transactions
    con.row_factory = sqlite3.Row
    con.execute("PRAGMA foreign_keys=ON")
    return con


def get_db():
    if "db" not in g:
        g.db = connect(current_app.config["DB_PATH"])
    return g.db


def close_db(_exc=None):
    con = g.pop("db", None)
    if con is not None:
        con.close()


def init_db(path):
    con = connect(path)
    con.executescript(SCHEMA)
    cols = [r["name"] for r in con.execute("PRAGMA table_info(users)")]
    if "mfa_confirmed" not in cols:
        con.execute("ALTER TABLE users ADD COLUMN mfa_confirmed INTEGER NOT NULL DEFAULT 0")
    if "last_totp" not in cols:                      # upgrade databases created by the earlier version
        con.execute("ALTER TABLE users ADD COLUMN last_totp INTEGER NOT NULL DEFAULT 0")
    con.close()


@contextmanager
def tx(con):
    """Atomic block. Safe to nest (inner blocks join the outer transaction)."""
    if con.in_transaction:
        yield
        return
    con.execute("BEGIN IMMEDIATE")
    try:
        yield
        con.execute("COMMIT")
    except Exception:
        con.execute("ROLLBACK")
        raise
