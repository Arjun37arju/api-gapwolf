import json

import httpx
import pytest
from fastapi.testclient import TestClient

from app.core.settings import settings
from app.database.db import (
    EXTRA_LIMIT, _json_limited, get_scan, init_db, list_scans, save_scan, set_finding_status,
)
from app.main import app
from app.schemas.findings import (
    Confidence, Finding, FindingStatus, Outcome, Severity, make_evidence,
)
from app.services.scan_manager import BaseCheck, CheckReport
from tests.helpers import PUBLIC_IP, make_target, new_mock, run_scan_with_respx

client = TestClient(app)


@pytest.fixture(autouse=True)
def isolated(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")
    db = tmp_path / "t.db"
    monkeypatch.setattr(settings, "database_path", str(db))
    init_db(db)
    return db


def finding(code="API-001", check_id="B1", endpoint="GET /orders/{id}", sev=Severity.HIGH,
            status=FindingStatus.SUSPECTED, extra=None):
    f = Finding(title="Missing ownership check", category="Authorization", endpoint=endpoint,
                severity=sev, confidence=Confidence.HIGH, impact="x", fix="y", status=status,
                evidence=make_evidence("GET", "http://127.0.0.1:5000/orders/2", {}, 200, "{}"),
                check_id=check_id, tags={"owasp_api": "API1:2023", "cwe": ["CWE-639"],
                                         "attack": [], "owasp_top10": None})
    f.evidence.update(extra or {})
    f.id = code
    return f


class FakeScan:
    def __init__(self, scan_id, findings, scope="127.0.0.1:5000", state="Completed"):
        self.id, self.findings, self.scope, self.state = scan_id, findings, scope, state

    def to_dict(self):
        return {"id": self.id, "state": self.state, "scope": self.scope, "requests_made": 3,
                "created_at": "2026-12-01T10:00:00+00:00", "started_at": "", "finished_at": "",
                "error": "", "results": [], "findings": [f.to_dict() for f in self.findings]}


def save(scan_id="scan0001", findings=None, **kw):
    save_scan(FakeScan(scan_id, findings if findings is not None else [finding()], **kw))
    return get_scan(scan_id)


# ---------------- saved fields ----------------

def test_tags_check_id_score_and_risk_are_saved_and_read_back():
    s = save(findings=[finding()])
    f = s["findings"][0]
    assert f["check_id"] == "B1" and f["tags"]["owasp_api"] == "API1:2023"
    assert f["score"] == 6.8                          # High x High x suspected = 8.0 x 0.85
    assert s["risk"]["score"] == 6.8 and s["risk"]["band"] == "Medium"


def test_status_changes_the_score():
    save()
    set_finding_status("scan0001", "API-001", "confirmed")
    assert get_scan("scan0001")["findings"][0]["score"] == 8.0


# ---------------- triage ----------------

def test_confirm_stores_status_and_note():
    save()
    r = set_finding_status("scan0001", "API-001", "Confirmed", "reproduced by hand")
    assert r == {"code": "API-001", "status": "confirmed", "note": "reproduced by hand"}
    f = get_scan("scan0001")["findings"][0]
    assert f["status"] == "confirmed" and f["triage_note"] == "reproduced by hand" and f["updated_at"]


def test_false_positive_needs_a_reason():
    save()
    with pytest.raises(ValueError, match="reason"):
        set_finding_status("scan0001", "API-001", "false positive", "  ")
    assert get_scan("scan0001")["findings"][0]["status"] == "suspected"


def test_bad_status_and_unknown_finding():
    save()
    with pytest.raises(ValueError):
        set_finding_status("scan0001", "API-001", "resolved")
    with pytest.raises(KeyError):
        set_finding_status("scan0001", "API-099", "confirmed")
    with pytest.raises(KeyError):
        set_finding_status("nope", "API-001", "confirmed")


def test_note_is_masked_and_cut():
    save()
    set_finding_status("scan0001", "API-001", "confirmed", "token Bearer abc123SECRET " + "x" * 500)
    note = get_scan("scan0001")["findings"][0]["triage_note"]
    assert "abc123SECRET" not in note and len(note) <= 300


def test_false_positive_is_remembered_for_the_next_scan_of_the_same_target():
    save("scan0001")
    set_finding_status("scan0001", "API-001", "false positive", "test account has this on purpose")
    s2 = save("scan0002", [finding()])
    f = s2["findings"][0]
    assert f["status"] == "false positive"
    assert "test account has this on purpose" in f["triage_note"]
    assert f["score"] == 0.0 and s2["risk"]["open_findings"] == 0


def test_a_false_positive_on_one_target_does_not_hide_another_target_or_endpoint():
    save("scan0001")
    set_finding_status("scan0001", "API-001", "false positive", "reason")
    other_target = save("scan0002", [finding()], scope="other.example:443")
    other_endpoint = save("scan0003", [finding(endpoint="GET /users/{id}")])
    other_check = save("scan0004", [finding(check_id="B2")])
    for s in (other_target, other_endpoint, other_check):
        assert s["findings"][0]["status"] == "suspected"


def test_changing_the_status_back_forgets_the_decision():
    save("scan0001")
    set_finding_status("scan0001", "API-001", "false positive", "reason")
    set_finding_status("scan0001", "API-001", "suspected")
    assert save("scan0002", [finding()])["findings"][0]["status"] == "suspected"


def test_fixed_is_not_remembered():
    save("scan0001")
    set_finding_status("scan0001", "API-001", "fixed")
    assert save("scan0002", [finding()])["findings"][0]["status"] == "suspected"


def test_false_positives_are_left_out_of_the_history_counts():
    save("scan0001", [finding("API-001"), finding("API-002", check_id="B2", endpoint="GET /x")])
    set_finding_status("scan0001", "API-001", "false positive", "reason")
    row = list_scans()[0]
    assert row["finding_count"] == 1 and row["high"] == 1


def test_saving_a_scan_again_replaces_it_and_keeps_the_remembered_decision():
    save("scan0001")
    set_finding_status("scan0001", "API-001", "false positive", "reason")
    again = save("scan0001", [finding()])
    assert again["findings"][0]["status"] == "false positive"


# ---------------- evidence is never cut into broken JSON ----------------

def test_big_evidence_extras_stay_valid_json():
    big = {"matrix": "m" * 9000, "small": "keep me", "list": ["a"] * 10}
    s = save(findings=[finding(extra=big)])
    ev = s["findings"][0]["evidence"]
    assert ev["_truncated"] is True and ev["small"] == "keep me" and "matrix" not in ev


def test_medium_evidence_is_kept_whole_now():
    extra = {"matrix": "m" * 3000}                      # the old 2000 cap used to cut this
    ev = save(findings=[finding(extra=extra)])["findings"][0]["evidence"]
    assert ev["matrix"] == "m" * 3000 and "_truncated" not in ev


def test_json_limited_always_returns_valid_json_within_the_limit():
    for size in (10, 100, 1000, 20000):
        text = _json_limited({"a": "x" * size, "b": "y" * size}, 300)
        assert len(text) <= 300 and isinstance(json.loads(text), dict)
    assert json.loads(_json_limited({"k": 1}, 100)) == {"k": 1}
    assert json.loads(_json_limited(["x" * 1000], 50)) == {"_truncated": True}
    assert EXTRA_LIMIT >= 4000


def test_secrets_in_extras_are_masked():
    text = _json_limited({"note": '"password": "hunter2"', "pw": "x"}, 1000)
    assert "hunter2" not in text
    assert "hunter2" not in json.dumps(save(findings=[finding(extra={"raw": '{"token": "abc"}'})]))


# ---------------- scan manager sets check id and tags ----------------

class OneFindingCheck(BaseCheck):
    id = "bfla_matrix"
    name = "t"
    category = "Authorization"

    async def run(self, scan):
        return CheckReport(Outcome.FINDING, "x", [Finding(
            title="t", category="Authorization", endpoint="GET /a", severity=Severity.HIGH,
            confidence=Confidence.HIGH, impact="i", fix="f", status=FindingStatus.CONFIRMED,
            evidence=make_evidence("GET", "http://api.example.com/a", {}, 200, "{}"))])


def test_scan_manager_adds_check_id_tags_score_and_risk():
    target = make_target("http://api.example.com/", [])
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP).mock(return_value=httpx.Response(200))
        scan = run_scan_with_respx(mock, [OneFindingCheck()], target)
    d = scan.to_dict()
    f = d["findings"][0]
    assert f["check_id"] == "bfla_matrix" and f["tags"]["owasp_api"] == "API5:2023"
    assert f["score"] == 8.0 and d["risk"] == {"score": 8.0, "band": "High", "open_findings": 1}


def test_a_check_can_set_its_own_tags():
    class Own(OneFindingCheck):
        async def run(self, scan):
            rep = await super().run(scan)
            rep.findings[0].tags = {"owasp_api": "API1:2023", "cwe": [], "attack": [], "owasp_top10": None}
            return rep
    target = make_target("http://api.example.com/", [])
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP).mock(return_value=httpx.Response(200))
        scan = run_scan_with_respx(mock, [Own()], target)
    assert scan.findings[0].tags["owasp_api"] == "API1:2023"


# ---------------- API ----------------

def test_api_confirm_and_false_positive_and_audit(isolated, tmp_path):
    save()
    r = client.patch("/scans/scan0001/findings/API-001", json={"status": "confirmed", "note": "yes"})
    assert r.status_code == 200 and r.json()["status"] == "confirmed"
    r = client.patch("/scans/scan0001/findings/API-001", json={"status": "false positive"})
    assert r.status_code == 400 and "reason" in r.json()["detail"]
    r = client.patch("/scans/scan0001/findings/API-001",
                     json={"status": "false positive", "note": "lab account"})
    assert r.status_code == 200
    assert client.get("/scans/scan0001/findings").json()["findings"][0]["status"] == "false positive"
    log = (tmp_path / "audit.log").read_text()
    assert "finding_triaged" in log and "lab account" not in log


def test_api_errors():
    save()
    assert client.patch("/scans/scan0001/findings/API-099", json={"status": "confirmed"}).status_code == 404
    assert client.patch("/scans/nope/findings/API-001", json={"status": "confirmed"}).status_code == 404
    assert client.patch("/scans/scan0001/findings/API-001", json={"status": "bogus"}).status_code == 400
    assert client.patch("/scans/scan0001/findings/API-001", json={}).status_code == 422


def test_api_refuses_a_scan_that_is_still_running():
    save("scan0002", state="Running")
    assert client.patch("/scans/scan0002/findings/API-001", json={"status": "confirmed"}).status_code == 409
    assert client.get("/scans/scan0002/chains").status_code == 409


def test_api_chains_follow_triage():
    save(findings=[finding("API-001", "jwt_alg_none"), finding("API-002", "bfla_matrix")])
    chains = client.get("/scans/scan0001/chains").json()["chains"]
    assert [c["id"] for c in chains] == ["forged-token-to-admin"]
    client.patch("/scans/scan0001/findings/API-001", json={"status": "false positive", "note": "r"})
    assert client.get("/scans/scan0001/chains").json()["chains"] == []


def test_api_risk_summary_groups_by_owasp():
    save(findings=[finding("API-001", "B1"), finding("API-002", "B2", endpoint="GET /x")])
    body = client.get("/scans/scan0001/risk").json()
    assert body["risk"]["open_findings"] == 2 and body["by_owasp"] == {"API1:2023": 2}
    assert "false positive" in body["allowed_statuses"]
