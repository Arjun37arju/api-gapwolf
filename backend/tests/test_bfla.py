import json

import httpx
import pytest

from app.database.db import get_scan, init_db, save_scan
from app.scanner.bfla import BFLA_CHECKS, BflaMatrixCheck
from app.scanner.payloads import BFLA_MAX_REQUESTS
from app.schemas.findings import (
    CheckResult, Confidence, Finding, FindingStatus, Outcome, Severity,
)
from app.services.auth_providers import _lab_http_allowed as REAL_LAB_RULE
from app.services.auth_token_providers import BearerTokenProvider
from app.core.settings import settings
from tests.helpers import (
    FakeProvider, FakeScan, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

LAB_FN = "app.scanner.bfla._lab_http_allowed"
ADMIN_BODY = '{"users": ["alice", "bob"]}'
ACCOUNTS = {"user_a": FakeProvider("a"), "admin": FakeProvider("b")}


@pytest.fixture(autouse=True)
def lab_on(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: True)


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def server(low_status=200, low_body=ADMIN_BODY, write_status=200):
    """/admin/* needs a login. admin always works. user_a gets low_status."""
    def handler(method, url, account, headers, body):
        if "/admin/" not in url and not url.endswith("/admin"):
            return R(200, '{"ok": true}')
        if account is None:
            return R(401)
        if account == "admin":
            return R(200, ADMIN_BODY)
        if method == "GET":
            return R(low_status, low_body if low_status == 200 else "")
        return R(write_status, "{}")
    return handler


def scan_for(handler, endpoints, accounts=None):
    return FakeScan(handler, url="http://127.0.0.1:5000/", endpoints=endpoints,
                    accounts=dict(ACCOUNTS if accounts is None else accounts))


ADMIN_GET = [{"method": "GET", "path": "/admin/users"}, "/orders"]


def test_vulnerable_admin_path_is_a_confirmed_finding_with_the_matrix():
    scan = scan_for(server(200), ADMIN_GET)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.severity == Severity.HIGH and f.confidence == Confidence.HIGH
    assert f.status == FindingStatus.CONFIRMED
    assert f.endpoint == "/admin/users"
    assert f.evidence["root_cause"] == "admin-role"
    assert "GET /admin/users  none=401 user_a=200 admin=200" in f.evidence["matrix"]
    assert any(line.startswith("GET /orders") for line in f.evidence["matrix"])  # recorded, not judged
    assert f.fix and f.impact


def test_secure_admin_path_passes_and_keeps_no_finding():
    scan = scan_for(server(403), ADMIN_GET)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.PASSED and not scan.findings


def test_normal_page_open_to_everyone_is_not_judged():
    scan = scan_for(server(200), ["/orders", "/products"])
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.SKIPPED and not scan.findings


def test_different_answer_for_low_role_is_only_suspected():
    scan = scan_for(server(200, low_body='{"users": []}'), ADMIN_GET)
    run_checks(scan, BFLA_CHECKS)
    f = scan.findings[0]
    assert f.confidence == Confidence.MEDIUM and f.status == FindingStatus.SUSPECTED


def test_works_without_an_admin_account_but_is_less_sure():
    scan = scan_for(server(200), ADMIN_GET, accounts={"user_a": FakeProvider("a")})
    run_checks(scan, BFLA_CHECKS)
    f = scan.findings[0]
    assert f.confidence == Confidence.MEDIUM
    assert "admin=-" in f.evidence["matrix"][0]
    assert all(c["account"] != "admin" for c in scan.calls)


def test_endpoint_flagged_admin_is_judged_even_without_admin_in_the_path():
    scan = scan_for(server(200), [{"method": "GET", "path": "/users/_debug", "admin": True}],
                    )
    # this path has no /admin/ so the fake server shows it to everyone
    assert run_checks(scan, BFLA_CHECKS)[0].outcome == Outcome.FINDING


def test_same_root_cause_as_check_b2_is_merged_not_repeated():
    scan = scan_for(server(200), ADMIN_GET)
    earlier = Finding(title="Normal user can reach an admin endpoint",
                      category="Authorization", endpoint="/admin/users",
                      severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                      impact="x", fix="y", evidence={"root_cause": "admin-role"})
    scan.add_finding(earlier)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.PASSED and "merged into API-001" in rep.message
    assert len(scan.findings) == 1
    assert "matrix" in earlier.evidence          # the matrix is kept as evidence


def test_write_by_normal_user_is_a_finding_and_admin_never_writes():
    eps = [{"method": "POST", "path": "/admin/users", "json": {"name": "x"}}]
    scan = scan_for(server(200), eps)
    run_checks(scan, BFLA_CHECKS)
    f = scan.findings[0]
    assert f.endpoint == "POST /admin/users"
    assert f.title.endswith("(POST)")
    writes = [c for c in scan.calls if c["method"] != "GET"]
    assert writes and all(c["account"] == "user_a" for c in writes)


def test_delete_is_never_sent():
    eps = [{"method": "DELETE", "path": "/admin/users/{id}"}, {"method": "GET", "path": "/admin/users"}]
    scan = scan_for(server(403), eps)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert all(c["method"] != "DELETE" for c in scan.calls)
    assert "DELETE endpoints are not tested" in rep.message


def test_writes_run_on_the_lab_only(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: False)
    eps = [{"method": "POST", "path": "/admin/users"}, {"method": "GET", "path": "/admin/users"}]
    scan = scan_for(server(200), eps)
    run_checks(scan, BFLA_CHECKS)
    assert all(c["method"] == "GET" for c in scan.calls)


def test_rejected_write_body_needs_manual_check():
    eps = [{"method": "POST", "path": "/admin/users"}]
    scan = scan_for(server(200, write_status=422), eps)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.MANUAL and "valid 'json' body" in rep.message


def test_odd_status_needs_manual_check():
    scan = scan_for(server(500), ADMIN_GET)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.MANUAL and not scan.findings


def test_no_known_id_asks_for_the_setting(monkeypatch):
    monkeypatch.setattr("app.scanner.mass_assignment.OWN_OBJECT_IDS", {})
    scan = scan_for(server(200), [{"method": "GET", "path": "/admin/users/{id}"}])
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert rep.outcome == Outcome.MANUAL and "OWN_OBJECT_IDS" in rep.message
    assert scan.calls == []


def test_missing_low_role_account_is_skipped_and_sends_nothing():
    scan = scan_for(server(200), ADMIN_GET, accounts={"admin": FakeProvider("b")})
    assert run_checks(scan, BFLA_CHECKS)[0].outcome == Outcome.SKIPPED
    assert scan.calls == []


def test_matrix_stops_at_the_request_budget():
    eps = [{"method": "GET", "path": "/admin/r%d" % i} for i in range(40)]
    scan = scan_for(server(403), eps)
    rep = run_checks(scan, BFLA_CHECKS)[0]
    assert len(scan.calls) <= BFLA_MAX_REQUESTS + 2
    assert "request budget" in rep.message


def test_auth_baseline_is_shared_with_other_checks():
    scan = scan_for(server(403), ADMIN_GET)
    url = "http://127.0.0.1:5000/admin/users"
    scan.__dict__["_auth_baseline"] = {url: R(401)}
    run_checks(scan, BFLA_CHECKS)
    plain = [c for c in scan.calls if c["url"] == url and c["account"] is None]
    assert plain == []


def test_matrix_evidence_survives_the_database_round_trip(tmp_path):
    """The evidence extras are stored as JSON capped at 2000 chars: the matrix
    must never push it over, or the scan cannot be reopened."""
    eps = [{"method": "GET", "path": "/admin/" + "x" * 250 + "%03d" % i}
           for i in range(25)]                    # long paths: the cap must keep it small
    scan = scan_for(server(200), eps)
    run_checks(scan, BFLA_CHECKS)

    class Saved:
        id, created_at = "bfla0001", "2026-12-20T10:00:00+00:00"
        findings = scan.findings

        def to_dict(self):
            return {"id": self.id, "state": "Completed", "scope": "x", "requests_made": 1,
                    "created_at": self.created_at, "started_at": "", "finished_at": "",
                    "error": "", "results": [], "findings": [f.to_dict() for f in self.findings]}

    db = tmp_path / "t.db"
    init_db(db)
    save_scan(Saved(), db)
    back = get_scan("bfla0001", db)
    assert back["findings"][0]["evidence"]["matrix"]
    assert len(json.dumps({k: v for k, v in scan.findings[0].evidence.items()
                           if k not in ("request", "response", "observed_at")})) < 2000


# ---------- full path: ScanManager + real safety gate + respx ----------

def gate_scan(monkeypatch, low_status):
    monkeypatch.setattr(LAB_FN, REAL_LAB_RULE)
    monkeypatch.setattr(settings, "allow_lab_exception", True)
    mock = new_mock()

    def handler(request):
        auth = request.headers.get("authorization", "")
        if not request.url.path.startswith("/admin/"):
            return httpx.Response(200, json={"ok": True})
        if not auth:
            return httpx.Response(401)
        if auth == "Bearer admin-token-value":
            return httpx.Response(200, text=ADMIN_BODY)
        return httpx.Response(low_status, text=ADMIN_BODY if low_status == 200 else "")

    mock.route(host="127.0.0.1").mock(side_effect=handler)
    target = make_target("http://127.0.0.1:%d/" % settings.lab_port,
                         [{"method": "GET", "path": "/admin/users"}])
    accounts = {"user_a": BearerTokenProvider("low-token-value-1"),
                "admin": BearerTokenProvider("admin-token-value")}
    return run_scan_with_respx(mock, BFLA_CHECKS, target, accounts)


def test_through_the_gate_vulnerable(monkeypatch):
    scan = gate_scan(monkeypatch, 200)
    assert scan.results[0].outcome == Outcome.FINDING
    assert scan.ctx.requests_made == 3                 # none, user_a, admin
    dump = json.dumps(scan.to_dict())
    assert "low-token-value-1" not in dump and "admin-token-value" not in dump


def test_through_the_gate_secure(monkeypatch):
    scan = gate_scan(monkeypatch, 403)
    assert scan.results[0].outcome == Outcome.PASSED and not scan.findings
