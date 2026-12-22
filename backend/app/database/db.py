"""SQLite storage (Step 21).

Saves scans, check results, findings and masked evidence, and reads them
back for the history screen. Every value goes in with '?' placeholders.
"""
import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path

from app.core.settings import settings
from app.database.migrations import fingerprint, migrate
from app.scanner.scoring import finding_score, scan_risk
from app.schemas.findings import redact_text

ALLOWED_STATUS = ("confirmed", "suspected", "manual review", "false positive", "fixed")
EXTRA_LIMIT = 8000

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id TEXT PRIMARY KEY,
    state TEXT NOT NULL,
    scope TEXT NOT NULL DEFAULT '',
    requests_made INTEGER NOT NULL DEFAULT 0,
    created_at TEXT NOT NULL DEFAULT '',
    started_at TEXT NOT NULL DEFAULT '',
    finished_at TEXT NOT NULL DEFAULT '',
    error TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS check_results (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    check_id TEXT NOT NULL,
    name TEXT NOT NULL,
    outcome TEXT NOT NULL,
    message TEXT NOT NULL DEFAULT '',
    duration_ms INTEGER NOT NULL DEFAULT 0,
    finding_count INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS findings (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    code TEXT NOT NULL,
    title TEXT NOT NULL,
    category TEXT NOT NULL,
    endpoint TEXT NOT NULL,
    severity TEXT NOT NULL,
    confidence TEXT NOT NULL,
    status TEXT NOT NULL,
    impact TEXT NOT NULL DEFAULT '',
    fix TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS evidence (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
    method TEXT NOT NULL DEFAULT '',
    url TEXT NOT NULL DEFAULT '',
    request_headers TEXT NOT NULL DEFAULT '{}',
    status_code INTEGER NOT NULL DEFAULT 0,
    response_body TEXT NOT NULL DEFAULT '',
    observed_at TEXT NOT NULL DEFAULT '',
    extra TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS reports (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    scan_id TEXT NOT NULL REFERENCES scans(id) ON DELETE CASCADE,
    file_name TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_results_scan ON check_results(scan_id);
CREATE INDEX IF NOT EXISTS idx_findings_scan ON findings(scan_id);
CREATE INDEX IF NOT EXISTS idx_evidence_finding ON evidence(finding_id);
CREATE INDEX IF NOT EXISTS idx_reports_scan ON reports(scan_id);
"""


def _db_path(path=None):
    return Path(path or getattr(settings, "database_path", "data/api-gapwolf.db"))


@contextmanager
def connect(path=None):
    p = _db_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p))
    conn.row_factory = sqlite3.Row
    conn.execute("PRAGMA foreign_keys = ON")
    try:
        conn.executescript(SCHEMA)
        migrate(conn, p)
        conn.commit()
    except Exception:
        conn.close()
        raise
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def init_db(path=None):
    """Create the database file and the 5 tables if they do not exist."""
    with connect(path):
        pass


def _clean(value, limit=2000):
    """Masks secrets once more before anything is written to disk."""
    return redact_text(str(value if value is not None else ""))[:limit]


def _now():
    return datetime.now(timezone.utc).isoformat()


def _loads(text, default):
    try:
        value = json.loads(text or "")
    except (TypeError, ValueError):
        return default
    return value if isinstance(value, type(default)) else default


def _mask_obj(value, depth=0):
    """Mask secrets inside every text value BEFORE it is turned into JSON.
    (After json.dumps a secret inside a text value is escaped and no longer matches.)"""
    if depth > 8:
        return "..."
    if isinstance(value, dict):
        return {str(k)[:100]: _mask_obj(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_mask_obj(v, depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def _json_limited(obj, limit):
    """JSON text that is ALWAYS valid and at most `limit` characters.
    The old code cut the text in the middle, which made it unreadable later.
    Secrets are masked; if it is still too long the biggest values are dropped."""
    obj = _mask_obj(obj)
    text = redact_text(json.dumps(obj))
    if len(text) <= limit:
        return text
    if isinstance(obj, dict):
        kept = dict(obj)
        for key in sorted(obj, key=lambda k: len(json.dumps(obj[k])), reverse=True):
            kept.pop(key)
            kept["_truncated"] = True
            text = redact_text(json.dumps(kept))
            if len(text) <= limit:
                return text
    return '{"_truncated": true}'


def save_scan(scan, path=None):
    """Save a finished scan with its check results, findings and evidence.
    Saving the same scan again replaces the old copy."""
    data = scan.to_dict()
    with connect(path) as conn:
        conn.execute("DELETE FROM scans WHERE id = ?", (data["id"],))
        conn.execute(
            "INSERT INTO scans (id, state, scope, requests_made, created_at, "
            "started_at, finished_at, error) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (data["id"], data["state"], _clean(data.get("scope"), 300),
             int(data.get("requests_made", 0)), data.get("created_at", ""),
             data.get("started_at", ""), data.get("finished_at", ""),
             _clean(data.get("error"), 200)))
        for r in data.get("results", []):
            conn.execute(
                "INSERT INTO check_results (scan_id, check_id, name, outcome, "
                "message, duration_ms, finding_count) VALUES (?, ?, ?, ?, ?, ?, ?)",
                (data["id"], r["check_id"], _clean(r["name"], 200), r["outcome"],
                 _clean(r.get("message"), 500), int(r.get("duration_ms", 0)),
                 int(r.get("finding_count", 0))))
        for f in data.get("findings", []):
            fp = fingerprint(data.get("scope", ""), f.get("check_id", ""),
                             f["endpoint"], f["category"], f["title"])
            status, note = f["status"], ""
            known = conn.execute("SELECT reason FROM suppressions WHERE fingerprint = ?",
                                 (fp,)).fetchone()
            if known is not None:        # a person already called this a false positive
                status, note = "false positive", "kept from an earlier scan: " + known[0]
            cur = conn.execute(
                "INSERT INTO findings (scan_id, code, title, category, endpoint, "
                "severity, confidence, status, impact, fix, check_id, tags, "
                "fingerprint, triage_note, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (data["id"], f["id"], _clean(f["title"], 300), f["category"],
                 _clean(f["endpoint"], 300), f["severity"], f["confidence"],
                 status, _clean(f.get("impact"), 1000), _clean(f.get("fix"), 1000),
                 _clean(f.get("check_id"), 60), _json_limited(f.get("tags") or {}, 1000),
                 fp, _clean(note, 300), _now() if note else ""))
            ev = f.get("evidence") or {}
            req, resp = ev.get("request") or {}, ev.get("response") or {}
            extra = {k: v for k, v in ev.items()
                     if k not in ("request", "response", "observed_at")}
            conn.execute(
                "INSERT INTO evidence (finding_id, method, url, request_headers, "
                "status_code, response_body, observed_at, extra) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                (cur.lastrowid, _clean(req.get("method"), 10),
                 _clean(req.get("url"), 300),
                 _json_limited(req.get("headers") or {}, 2000),
                 int(resp.get("status", 0)), _clean(resp.get("body"), 500),
                 ev.get("observed_at", ""), _json_limited(extra, EXTRA_LIMIT)))
    return data["id"]


def list_scans(limit=50, path=None):
    """Screen-ready history: one row per scan with finding counts by severity."""
    limit = max(1, min(int(limit), 500))
    sql = """
        SELECT s.id, s.state, s.scope, s.requests_made, s.created_at, s.finished_at,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.status != 'false positive') AS finding_count,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity = 'Critical' AND f.status != 'false positive') AS critical,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity = 'High' AND f.status != 'false positive') AS high,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity = 'Medium' AND f.status != 'false positive') AS medium,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity = 'Low' AND f.status != 'false positive') AS low,
          (SELECT COUNT(*) FROM findings f WHERE f.scan_id = s.id AND f.severity = 'Info' AND f.status != 'false positive') AS info
        FROM scans s
        ORDER BY s.created_at DESC, s.rowid DESC
        LIMIT ?
    """
    with connect(path) as conn:
        return [dict(r) for r in conn.execute(sql, (limit,))]


def get_scan(scan_id, path=None):
    """Reopen one scan. Same shape as Scan.to_dict(), plus a 'reports' list."""
    with connect(path) as conn:
        row = conn.execute("SELECT * FROM scans WHERE id = ?", (scan_id,)).fetchone()
        if row is None:
            raise KeyError("scan not found")
        results = [dict(r) for r in conn.execute(
            "SELECT check_id, name, outcome, message, duration_ms, finding_count "
            "FROM check_results WHERE scan_id = ? ORDER BY id", (scan_id,))]
        findings = []
        for f in conn.execute(
                "SELECT * FROM findings WHERE scan_id = ? ORDER BY id", (scan_id,)):
            e = conn.execute("SELECT * FROM evidence WHERE finding_id = ?",
                             (f["id"],)).fetchone()
            evidence = {}
            if e is not None:
                evidence = {
                    "request": {"method": e["method"], "url": e["url"],
                                "headers": _loads(e["request_headers"], {})},
                    "response": {"status": e["status_code"], "body": e["response_body"]},
                    "observed_at": e["observed_at"],
                }
                evidence.update(_loads(e["extra"], {}))
            findings.append({
                "id": f["code"], "title": f["title"], "category": f["category"],
                "endpoint": f["endpoint"], "severity": f["severity"],
                "confidence": f["confidence"], "status": f["status"],
                "evidence": evidence, "impact": f["impact"], "fix": f["fix"],
                "check_id": f["check_id"], "tags": _loads(f["tags"], {}),
                "score": finding_score(f["severity"], f["confidence"], f["status"]),
                "fingerprint": f["fingerprint"], "triage_note": f["triage_note"],
                "updated_at": f["updated_at"],
            })
        reports = [dict(r) for r in conn.execute(
            "SELECT file_name, created_at FROM reports WHERE scan_id = ? ORDER BY id",
            (scan_id,))]
        return {
            "id": row["id"], "state": row["state"], "scope": row["scope"],
            "requests_made": row["requests_made"], "created_at": row["created_at"],
            "started_at": row["started_at"], "finished_at": row["finished_at"],
            "error": row["error"], "results": results, "findings": findings,
            "reports": reports, "risk": scan_risk(findings),
        }


def add_report(scan_id, file_name, path=None):
    """Remember a generated PDF (used in Step 23). Stores the bare file name only."""
    name = Path(str(file_name).replace("\\", "/")).name
    with connect(path) as conn:
        conn.execute(
            "INSERT INTO reports (scan_id, file_name, created_at) VALUES (?, ?, ?)",
            (scan_id, name, _now()))


def set_finding_status(scan_id, code, status, note="", path=None):
    """Triage one finding: confirm it, mark it a false positive, or mark it fixed.

    A false positive is also remembered (by fingerprint) so the same problem on
    the same target stays marked in later scans. Setting any other status
    forgets that decision. Returns the new status and note."""
    status = str(status or "").strip().lower()
    if status not in ALLOWED_STATUS:
        raise ValueError("status must be one of: " + ", ".join(ALLOWED_STATUS))
    note = _clean(note, 300).strip()
    if status == "false positive" and not note:
        raise ValueError("a false positive needs a short reason")
    with connect(path) as conn:
        row = conn.execute("SELECT id, fingerprint FROM findings WHERE scan_id = ? AND code = ?",
                           (scan_id, code)).fetchone()
        if row is None:
            raise KeyError("finding not found")
        conn.execute("UPDATE findings SET status = ?, triage_note = ?, updated_at = ? WHERE id = ?",
                     (status, note, _now(), row["id"]))
        if status == "false positive":
            conn.execute("INSERT OR REPLACE INTO suppressions (fingerprint, reason, created_at) "
                         "VALUES (?, ?, ?)", (row["fingerprint"], note, _now()))
        else:
            conn.execute("DELETE FROM suppressions WHERE fingerprint = ?", (row["fingerprint"],))
    return {"code": code, "status": status, "note": note}
