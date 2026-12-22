import json
import sqlite3

import pytest

from app.database import migrations
from app.database.db import SCHEMA, connect, get_scan, init_db, list_scans, save_scan
from app.database.migrations import LATEST, fingerprint, migrate

# The version 1 tables exactly as the first releases created them.
V1_TABLES = SCHEMA


def make_v1_db(path, broken_extra=True):
    """A database as an earlier release left it: 1 scan, 2 findings, no new columns."""
    conn = sqlite3.connect(str(path))
    conn.executescript(V1_TABLES)
    conn.execute("INSERT INTO scans (id, state, scope, requests_made, created_at) "
                 "VALUES ('old00001', 'Completed', '127.0.0.1:5000', 7, '2026-11-01T10:00:00+00:00')")
    conn.execute("INSERT INTO check_results (scan_id, check_id, name, outcome) "
                 "VALUES ('old00001', 'B1', 'BOLA', 'Finding')")
    for i, title in enumerate(["Missing ownership check", "Verbose error"], start=1):
        conn.execute(
            "INSERT INTO findings (scan_id, code, title, category, endpoint, severity, "
            "confidence, status) VALUES ('old00001', ?, ?, 'Authorization', 'GET /orders/{id}', "
            "'High', 'High', 'suspected')", ("API-00%d" % i, title))
    good = json.dumps({"root_cause": "object-ownership"})
    cut = json.dumps({"matrix": "x" * 3000})[:2000]            # what the old 2000 cap produced
    conn.execute("INSERT INTO evidence (finding_id, method, url, status_code, extra) "
                 "VALUES (1, 'GET', 'http://x/1', 200, ?)", (good,))
    conn.execute("INSERT INTO evidence (finding_id, method, url, status_code, extra, request_headers) "
                 "VALUES (2, 'GET', 'http://x/2', 200, ?, ?)", (cut if broken_extra else good, '{"a": "b'))
    conn.commit()
    conn.close()
    return path


def columns(path, table):
    conn = sqlite3.connect(str(path))
    try:
        return {r[1] for r in conn.execute("PRAGMA table_info(%s)" % table)}
    finally:
        conn.close()


def user_version(path):
    conn = sqlite3.connect(str(path))
    try:
        return conn.execute("PRAGMA user_version").fetchone()[0]
    finally:
        conn.close()


def test_a_new_database_is_at_the_latest_version(tmp_path):
    p = tmp_path / "new.db"
    init_db(p)
    assert user_version(p) == LATEST
    assert {"check_id", "tags", "fingerprint", "triage_note", "updated_at"} <= columns(p, "findings")


def test_an_old_database_is_upgraded_and_keeps_its_data(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    assert user_version(p) == 0 and "fingerprint" not in columns(p, "findings")
    scan = get_scan("old00001", p)                      # opening it runs the migration
    assert user_version(p) == LATEST
    assert [f["id"] for f in scan["findings"]] == ["API-001", "API-002"]
    assert scan["findings"][0]["title"] == "Missing ownership check"
    assert scan["requests_made"] == 7 and scan["results"][0]["check_id"] == "B1"
    assert scan["findings"][0]["evidence"]["root_cause"] == "object-ownership"
    assert scan["findings"][0]["tags"] == {} and scan["findings"][0]["check_id"] == ""


def test_cut_off_evidence_is_repaired_instead_of_breaking_the_scan(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    f2 = get_scan("old00001", p)["findings"][1]
    assert f2["evidence"]["_truncated"] is True
    assert f2["evidence"]["request"]["headers"] == {}


def test_old_findings_get_fingerprints(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    scan = get_scan("old00001", p)
    assert all(len(f["fingerprint"]) == 16 for f in scan["findings"])
    assert scan["findings"][0]["fingerprint"] != scan["findings"][1]["fingerprint"]


def test_a_backup_is_written_once_before_the_first_migration(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    before = p.read_bytes()
    init_db(p)
    backup = tmp_path / "old.db.bak-v1"
    assert backup.exists()
    old = sqlite3.connect(str(backup))
    try:
        assert "fingerprint" not in {r[1] for r in old.execute("PRAGMA table_info(findings)")}
        assert old.execute("SELECT COUNT(*) FROM findings").fetchone()[0] == 2
    finally:
        old.close()
    assert before != p.read_bytes()
    stamp = backup.stat().st_mtime_ns
    init_db(p)
    assert backup.stat().st_mtime_ns == stamp          # not rewritten


def test_an_empty_old_database_needs_no_backup(tmp_path):
    p = tmp_path / "empty.db"
    conn = sqlite3.connect(str(p))
    conn.executescript(V1_TABLES)
    conn.commit()
    conn.close()
    init_db(p)
    assert not (tmp_path / "empty.db.bak-v1").exists() and user_version(p) == LATEST


def test_migrating_twice_changes_nothing(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    init_db(p)
    first = get_scan("old00001", p)
    conn = sqlite3.connect(str(p))
    conn.execute("PRAGMA user_version = 1")             # pretend it never ran
    conn.commit()
    conn.close()
    init_db(p)                                          # runs the migration again
    assert get_scan("old00001", p) == first
    assert user_version(p) == LATEST


def test_a_failing_migration_rolls_back_and_keeps_the_old_version(tmp_path, monkeypatch):
    p = make_v1_db(tmp_path / "old.db")

    def boom(conn):
        conn.execute("ALTER TABLE findings ADD COLUMN half_done TEXT")
        raise RuntimeError("boom")
    monkeypatch.setattr(migrations, "MIGRATIONS", [(2, "bad", boom)])
    with pytest.raises(RuntimeError):
        init_db(p)
    assert "half_done" not in columns(p, "findings")
    assert user_version(p) == 0
    monkeypatch.undo()
    assert get_scan("old00001", p)["id"] == "old00001"      # and a good run still works


def test_migrations_are_numbered_in_order_without_gaps():
    numbers = [m[0] for m in migrations.MIGRATIONS]
    assert numbers == list(range(2, 2 + len(numbers))) and LATEST == numbers[-1]


def test_list_scans_works_on_an_upgraded_database(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    rows = list_scans(path=p)
    assert rows[0]["id"] == "old00001" and rows[0]["high"] == 2


def test_fingerprint_is_stable_and_separates_targets_and_endpoints():
    a = fingerprint("127.0.0.1:5000", "B1", "GET /orders/{id}")
    assert a == fingerprint("127.0.0.1:5000", "B1", "GET /orders/{id}")
    assert a != fingerprint("other.example:443", "B1", "GET /orders/{id}")
    assert a != fingerprint("127.0.0.1:5000", "B1", "GET /users/{id}")
    assert a != fingerprint("127.0.0.1:5000", "B2", "GET /orders/{id}")
    assert len(a) == 16
    legacy = fingerprint("s", "", "GET /x", "Cat", "Title")
    assert legacy != fingerprint("s", "", "GET /x", "Cat", "Other title")


def test_migrate_function_reports_what_it_applied(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    conn = sqlite3.connect(str(p))
    try:
        assert migrate(conn, p) == [2]
        conn.commit()
        assert migrate(conn, p) == []
    finally:
        conn.close()


def test_failed_migration_is_undone_on_the_same_connection(tmp_path, monkeypatch):
    p = make_v1_db(tmp_path / "old.db")

    def boom(conn):
        conn.execute("ALTER TABLE findings ADD COLUMN half_done TEXT")
        raise RuntimeError("boom")
    monkeypatch.setattr(migrations, "MIGRATIONS", [(2, "bad", boom)])
    conn = sqlite3.connect(str(p))
    try:
        with pytest.raises(RuntimeError):
            migrate(conn, p)
        assert "half_done" not in {r[1] for r in conn.execute("PRAGMA table_info(findings)")}
        assert not conn.in_transaction
    finally:
        conn.close()


def test_an_existing_backup_is_never_overwritten_even_if_migrations_run_again(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    init_db(p)
    backup = tmp_path / "old.db.bak-v1"
    original = backup.read_bytes()
    conn = sqlite3.connect(str(p))
    conn.execute("UPDATE scans SET requests_made = 999")
    conn.execute("PRAGMA user_version = 1")
    conn.commit()
    conn.close()
    init_db(p)                                       # migration runs again
    assert backup.read_bytes() == original


def test_broken_header_text_is_replaced_in_the_file_itself(tmp_path):
    p = make_v1_db(tmp_path / "old.db")
    init_db(p)
    conn = sqlite3.connect(str(p))
    try:
        raw = conn.execute("SELECT request_headers, extra FROM evidence WHERE id = 2").fetchone()
    finally:
        conn.close()
    assert raw == ("{}", '{"_truncated": true}')
