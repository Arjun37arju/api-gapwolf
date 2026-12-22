"""Database migrations.

The five tables in db.SCHEMA are version 1 (what every earlier database has).
Each migration below moves the file up one version. The version is stored in
SQLite's own "user_version" field, so a migration runs exactly once per file.

Safety for existing data:
  * Before the FIRST migration of a file that already holds scans, a copy is
    written next to it (name.db.bak-v1) using SQLite's backup API.
  * Migrations only ADD columns, tables and indexes, or repair rows that are
    already broken. They never drop or rename anything.
  * Running them twice is harmless (columns are checked before they are added).
"""
import hashlib
import json
import sqlite3
from pathlib import Path


def fingerprint(scope, check_id, endpoint, category="", title=""):
    """A stable id for 'the same problem on the same target' across scans.
    Used to remember false-positive decisions."""
    if check_id:
        key = "|".join([str(scope), str(check_id), str(endpoint)])
    else:                                       # findings saved before check ids existed
        key = "|".join([str(scope), str(category), str(title), str(endpoint)])
    return hashlib.sha1(key.encode("utf-8", "replace")).hexdigest()[:16]


def _columns(conn, table):
    return {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}


def _add_column(conn, table, name, ddl):
    if name not in _columns(conn, table):
        conn.execute("ALTER TABLE %s ADD COLUMN %s %s" % (table, name, ddl))


def _valid_json(text):
    try:
        json.loads(text)
        return True
    except (TypeError, ValueError):
        return False


def _v2(conn):
    """Triage fields, tags, fingerprints, suppressions; repair cut-off evidence."""
    _add_column(conn, "findings", "check_id", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "findings", "tags", "TEXT NOT NULL DEFAULT '{}'")
    _add_column(conn, "findings", "fingerprint", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "findings", "triage_note", "TEXT NOT NULL DEFAULT ''")
    _add_column(conn, "findings", "updated_at", "TEXT NOT NULL DEFAULT ''")
    conn.execute(
        "CREATE TABLE IF NOT EXISTS suppressions ("
        "fingerprint TEXT PRIMARY KEY, reason TEXT NOT NULL DEFAULT '', "
        "created_at TEXT NOT NULL DEFAULT '')")
    conn.execute("CREATE INDEX IF NOT EXISTS idx_findings_fp ON findings(fingerprint)")
    # Old rows whose evidence text was cut off in the middle are no longer valid
    # JSON and would break reading the scan back. Mark them instead.
    for row in conn.execute("SELECT id, extra, request_headers FROM evidence").fetchall():
        if not _valid_json(row[1]):
            conn.execute("UPDATE evidence SET extra = ? WHERE id = ?",
                         ('{"_truncated": true}', row[0]))
        if not _valid_json(row[2]):
            conn.execute("UPDATE evidence SET request_headers = '{}' WHERE id = ?", (row[0],))
    for row in conn.execute(
            "SELECT f.id, f.category, f.title, f.endpoint, s.scope FROM findings f "
            "JOIN scans s ON s.id = f.scan_id WHERE f.fingerprint = ''").fetchall():
        conn.execute("UPDATE findings SET fingerprint = ? WHERE id = ?",
                     (fingerprint(row[4], "", row[3], row[1], row[2]), row[0]))


# (version, description, function). Append new ones; never edit an old one.
MIGRATIONS = [
    (2, "triage fields, tags, fingerprints, suppressions, evidence repair", _v2),
]
LATEST = MIGRATIONS[-1][0]


def current_version(conn):
    return max(int(conn.execute("PRAGMA user_version").fetchone()[0]), 1)


def _backup(conn, db_file, version):
    """Copy a database that holds scans before its first migration."""
    if not db_file or str(db_file) == ":memory:":
        return
    if not conn.execute("SELECT 1 FROM scans LIMIT 1").fetchone():
        return
    target = Path(str(db_file) + ".bak-v%d" % version)
    if target.exists():
        return
    dest = sqlite3.connect(str(target))
    try:
        conn.backup(dest)
    finally:
        dest.close()


def migrate(conn, db_file=None):
    """Bring the open database up to LATEST. Returns the list of versions applied."""
    version = current_version(conn)
    applied = []
    for number, _description, func in MIGRATIONS:
        if number <= version:
            continue
        if not applied:
            conn.commit()
            _backup(conn, db_file, version)
        conn.execute("BEGIN")                 # DDL is transactional in SQLite: all or nothing
        try:
            func(conn)
            conn.execute("PRAGMA user_version = %d" % int(number))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        applied.append(number)
    return applied
