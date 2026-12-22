import json

import pytest
from fastapi.testclient import TestClient

from app.core.settings import settings
from app.core.url_validation import clean_target_url
from app.database.db import get_scan, init_db, save_scan
from app.main import app
from app.schemas.findings import Confidence, Finding, FindingStatus, Severity, make_evidence

client = TestClient(app)
URL = "https://api.example.com/"
SCOPE = clean_target_url(URL)["scope"]


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")
    db = tmp_path / "t.db"
    monkeypatch.setattr(settings, "database_path", str(db))
    monkeypatch.setattr(settings, "reports_dir", str(tmp_path / "reports"))
    init_db(db)
    return tmp_path


def finding(code, check_id, endpoint="GET /a", status=FindingStatus.SUSPECTED):
    f = Finding(title="t " + code, category="c", endpoint=endpoint, severity=Severity.HIGH,
                confidence=Confidence.HIGH, impact="i", fix="f", status=status,
                evidence=make_evidence("GET", "http://x/a", {}, 200, "{}"), check_id=check_id,
                tags={"owasp_api": "API1:2023", "owasp_top10": None, "cwe": ["CWE-639"], "attack": []})
    f.id = code
    return f


class FakeScan:
    def __init__(self, scan_id, findings, outcomes=None, scope=SCOPE, state="Completed"):
        self.id, self.findings, self.scope, self.state = scan_id, findings, scope, state
        self.outcomes = outcomes or {}

    def to_dict(self):
        return {"id": self.id, "state": self.state, "scope": self.scope, "requests_made": 5,
                "created_at": "2026-12-01T10:00:00+00:00", "started_at": "2026-12-01T10:00:00+00:00",
                "finished_at": "2026-12-01T10:01:00+00:00", "error": "",
                "results": [{"check_id": c, "name": c, "outcome": o, "message": "", "duration_ms": 1,
                             "finding_count": 0} for c, o in self.outcomes.items()],
                "findings": [f.to_dict() for f in self.findings]}


def save(scan_id, findings, outcomes=None, **kw):
    save_scan(FakeScan(scan_id, findings, outcomes, **kw))


# ---------------- exports ----------------

def test_export_json_html_sarif_and_headers():
    save("scan0001", [finding("API-001", "B1")])
    j = client.get("/scans/scan0001/export/json")
    assert j.status_code == 200 and j.headers["content-type"].startswith("application/json")
    assert json.loads(j.text)["scan"]["findings"][0]["check_id"] == "B1"
    h = client.get("/scans/scan0001/export/html")
    assert h.headers["content-type"].startswith("text/html") and "default-src 'none'" in h.headers["content-security-policy"]
    assert h.headers["x-content-type-options"] == "nosniff" and "<script" not in h.text
    s = client.get("/scans/scan0001/export/sarif")
    assert s.headers["content-type"].startswith("application/sarif+json")
    assert json.loads(s.text)["version"] == "2.1.0"


def test_export_pdf_and_download_flag():
    save("scan0001", [finding("API-001", "B1")])
    r = client.get("/scans/scan0001/export/pdf")
    assert r.status_code == 200 and r.content.startswith(b"%PDF") and "inline" in r.headers["content-disposition"]
    d = client.get("/scans/scan0001/export/json?download=true")
    assert d.headers["content-disposition"] == 'attachment; filename="api-gapwolf-scan0001.json"'


def test_export_errors_and_audit(isolated):
    save("scan0001", [finding("API-001", "B1")])
    save("scan0002", [], state="Running")
    assert client.get("/scans/scan0001/export/xml").status_code == 400
    assert client.get("/scans/nope/export/json").status_code == 404
    assert client.get("/scans/scan0002/export/json").status_code == 409
    client.get("/scans/scan0001/export/json")
    assert "report_exported" in (isolated / "audit.log").read_text()


def test_export_reflects_triage():
    save("scan0001", [finding("API-001", "B1")])
    client.patch("/scans/scan0001/findings/API-001", json={"status": "false positive", "note": "lab only"})
    out = json.loads(client.get("/scans/scan0001/export/json").text)
    assert out["scan"]["findings"][0]["status"] == "false positive" and out["scan"]["risk"]["open_findings"] == 0
    sarif = json.loads(client.get("/scans/scan0001/export/sarif").text)
    assert sarif["runs"][0]["results"][0]["suppressions"][0]["justification"] == "lab only"


# ---------------- compare ----------------

def two_scans():
    save("old00001", [finding("API-001", "B1"), finding("API-002", "B2", "GET /b")],
         {"B1": "Finding", "B2": "Finding"})
    save("new00001", [finding("API-001", "B1")], {"B1": "Finding", "B2": "Passed"})


def test_compare_endpoint_is_read_only_by_default():
    two_scans()
    r = client.post("/compare", json={"old": "old00001", "new": "new00001"})
    assert r.status_code == 200
    body = r.json()
    assert body["summary"]["resolved"] == 1 and body["summary"]["still_open"] == 1 and body["marked_fixed"] == []
    assert [f["status"] for f in get_scan("old00001")["findings"]] == ["suspected", "suspected"]


def test_compare_mark_fixed_changes_only_resolved_findings():
    two_scans()
    body = client.post("/compare", json={"old": "old00001", "new": "new00001", "mark_fixed": True}).json()
    assert body["marked_fixed"] == ["API-002"]
    old = {f["id"]: f for f in get_scan("old00001")["findings"]}
    assert old["API-002"]["status"] == "fixed" and "new00001" in old["API-002"]["triage_note"]
    assert old["API-001"]["status"] == "suspected"
    assert [f["status"] for f in get_scan("new00001")["findings"]] == ["suspected"]


def test_mark_fixed_never_touches_a_check_that_was_not_rerun():
    save("old00001", [finding("API-001", "B1")], {"B1": "Finding"})
    save("new00001", [], {"B1": "Skipped"})
    body = client.post("/compare", json={"old": "old00001", "new": "new00001", "mark_fixed": True}).json()
    assert body["marked_fixed"] == [] and body["summary"]["not_retested"] == 1
    assert get_scan("old00001")["findings"][0]["status"] == "suspected"


def test_mark_fixed_is_refused_for_different_targets():
    save("old00001", [finding("API-001", "B1")], {"B1": "Finding"})
    save("new00001", [], {"B1": "Passed"}, scope="other.example:443")
    body = client.post("/compare", json={"old": "old00001", "new": "new00001", "mark_fixed": True}).json()
    assert body["same_target"] is False and body["marked_fixed"] == []
    assert get_scan("old00001")["findings"][0]["status"] == "suspected"


def test_compare_errors():
    save("old00001", [])
    save("run00001", [], state="Running")
    assert client.post("/compare", json={"old": "old00001", "new": "nope"}).status_code == 404
    assert client.post("/compare", json={"old": "old00001", "new": "run00001"}).status_code == 409
    assert client.post("/compare", json={"old": "old00001"}).status_code == 422


# ---------------- retest ----------------

@pytest.fixture
def started(monkeypatch):
    calls = []

    async def fake_start(req):
        calls.append(req)
        return {"id": "newscan01", "state": "Running"}
    monkeypatch.setattr("app.api.retest.start_scan", fake_start)
    return calls


def test_retest_runs_only_checks_with_open_findings(started):
    save("old00001", [finding("API-001", "B1"), finding("API-002", "B1", "GET /b"),
                      finding("API-003", "B2", status=FindingStatus.FALSE_POSITIVE),
                      finding("API-004", "jwt_alg_none", status=FindingStatus.CONFIRMED),
                      finding("API-005", "inventory_old_versions", status=FindingStatus.FIXED)])
    r = client.post("/scans/old00001/retest", json={"url": URL, "permission_confirmed": True,
                                                    "endpoints": ["/a"], "check_ids": ["B5"]})
    assert r.status_code == 200
    body = r.json()
    assert body["retest_of"] == "old00001" and body["checks"] == ["B1", "jwt_alg_none"]
    assert started[0].check_ids == ["B1", "jwt_alg_none"] and started[0].endpoints == ["/a"]
    assert started[0].permission_confirmed is True and body["scan"]["id"] == "newscan01"


def test_retest_refuses_a_different_target(started):
    save("old00001", [finding("API-001", "B1")])
    r = client.post("/scans/old00001/retest", json={"url": "https://other.example.com/",
                                                    "permission_confirmed": True})
    assert r.status_code == 400 and "does not match" in r.json()["detail"] and started == []


def test_retest_with_nothing_to_retest(started):
    save("old00001", [finding("API-001", "B1", status=FindingStatus.FIXED)])
    r = client.post("/scans/old00001/retest", json={"url": URL, "permission_confirmed": True})
    assert r.status_code == 400 and "no open findings" in r.json()["detail"] and started == []


def test_retest_errors(started):
    save("old00001", [finding("API-001", "B1")])
    save("run00001", [finding("API-001", "B1")], state="Running")
    assert client.post("/scans/nope/retest", json={"url": URL, "permission_confirmed": True}).status_code == 404
    assert client.post("/scans/run00001/retest", json={"url": URL, "permission_confirmed": True}).status_code == 409
    assert client.post("/scans/old00001/retest", json={"url": "ftp://bad", "permission_confirmed": True}).status_code == 400
    assert started == []


def test_retest_keeps_the_permission_rule(started):
    save("old00001", [finding("API-001", "B1")])
    r = client.post("/scans/old00001/retest", json={"url": URL, "permission_confirmed": False})
    # the retest hands the request to the normal scan start, which rejects it; here the fake accepts,
    # so the flag must reach it unchanged
    assert r.status_code == 200 and started[0].permission_confirmed is False


def test_retest_audit(started, isolated):
    save("old00001", [finding("API-001", "B1")])
    client.post("/scans/old00001/retest", json={"url": URL, "permission_confirmed": True})
    assert "retest_started" in (isolated / "audit.log").read_text()


def test_pdf_download_flag_sets_attachment():
    save("scan0001", [finding("API-001", "B1")])
    r = client.get("/scans/scan0001/export/pdf?download=true")
    assert r.headers["content-disposition"].startswith("attachment")


def test_mark_fixed_guard_holds_even_if_the_comparison_were_wrong(monkeypatch):
    two_scans()
    monkeypatch.setattr("app.api.retest.compare_scans", lambda old, new: {
        "same_target": False, "resolved": [{"id": "API-002"}], "summary": {}})
    body = client.post("/compare", json={"old": "old00001", "new": "new00001", "mark_fixed": True}).json()
    assert body["marked_fixed"] == []
    assert get_scan("old00001")["findings"][1]["status"] == "suspected"
