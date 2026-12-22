import json

import httpx
import pytest

from app.core.safety_gate import RequestBlocked
from app.scanner.inventory_checks import (
    INVENTORY_CHECKS, CommonPathsCheck, OldVersionsCheck, _is_known,
)
from app.scanner.payloads import INVENTORY_PATHS, MAX_OLD_VERSION_ENDPOINTS
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from tests.helpers import (
    FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

KNOWN = [{"method": "GET", "path": "/api/v1/books"}, {"method": "GET", "path": "/users/{id}"}]


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def scan_for(handler, endpoints=KNOWN, accounts=None):
    return FakeScan(handler, url="http://api.example.com/", endpoints=endpoints,
                    accounts=accounts or {})


def run_one(check, scan):
    return run_checks(scan, [check])[0]


def site(live):
    """live: {path: status}; everything else is 404."""
    def handler(method, url, account, headers, body):
        path = "/" + url.split("://", 1)[1].split("/", 1)[1]
        return R(live.get(path, 404), "body of " + path)
    return handler


# ---------------- _is_known ----------------

def test_is_known_exact_template_and_prefix():
    known = ["/users/{id}", "/api/v1/books"]
    assert _is_known("/users/5", known)
    assert _is_known("/api/v1/books", known)
    assert _is_known("/api/v1/books/", known)
    assert _is_known("/api/v1/books/9", known)             # under a known path
    assert not _is_known("/users", known)                   # parent of a known path is not known
    assert not _is_known("/api/v1", known)
    assert not _is_known("/admin", known)


# ---------------- common paths ----------------

def test_undocumented_paths_found_low_suspected():
    scan = scan_for(site({"/admin": 403, "/internal": 200, "/api/v2": 200}))
    rep = run_one(CommonPathsCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.LOW and f.confidence == Confidence.LOW
    assert f.status == FindingStatus.SUSPECTED
    assert {p["path"] for p in f.evidence["paths"]} == {"/admin", "/internal", "/api/v2"}
    assert "/admin (403)" in f.title


def test_known_paths_are_not_reported():
    scan = scan_for(site({"/api/v1": 200, "/users": 200}), endpoints=KNOWN + [{"method": "GET", "path": "/users"}])
    rep = run_one(CommonPathsCheck(), scan)
    assert "http://api.example.com/users" not in [c["url"] for c in scan.calls]
    assert "http://api.example.com/api/v1" in [c["url"] for c in scan.calls]    # a parent is not known
    assert [p["path"] for p in rep.findings[0].evidence["paths"]] == ["/api/v1"]


def test_clean_server_passes():
    rep = run_one(CommonPathsCheck(), scan_for(site({})))
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_catch_all_server_is_not_reported():
    rep = run_one(CommonPathsCheck(), scan_for(lambda *a: R(200, "<html>app</html>")))
    assert rep.outcome == Outcome.SKIPPED and not rep.findings


def test_catch_all_401_is_not_reported_either():
    rep = run_one(CommonPathsCheck(), scan_for(lambda *a: R(401, "login")))
    assert rep.outcome == Outcome.SKIPPED


def test_server_error_on_control_skips():
    assert run_one(CommonPathsCheck(), scan_for(lambda *a: R(500, "x"))).outcome == Outcome.SKIPPED


def test_without_endpoint_list_it_is_skipped_and_sends_nothing():
    scan = scan_for(site({"/admin": 200}), endpoints=[])
    assert run_one(CommonPathsCheck(), scan).outcome == Outcome.SKIPPED and scan.calls == []


def test_sends_get_without_login_and_stays_inside_the_list():
    scan = scan_for(site({}), accounts={"user_a": object()})
    run_one(CommonPathsCheck(), scan)
    assert {c["method"] for c in scan.calls} == {"GET"}
    assert {c["account"] for c in scan.calls} == {None}
    assert len(scan.calls) <= len(INVENTORY_PATHS) + 1


def test_blocked_paths_are_skipped_budget_stops():
    def blocked(m, u, a, h, b):
        if u.endswith("/admin"):
            raise RequestBlocked("path is outside the approved scope")
        return R(404, "x")
    assert run_one(CommonPathsCheck(), scan_for(blocked)).outcome == Outcome.PASSED

    def over(m, u, a, h, b):
        raise RequestBlocked("request budget used up")
    with pytest.raises(RequestBlocked):
        run_one(CommonPathsCheck(), scan_for(over))


def test_control_blocked_is_skipped():
    def blocked(m, u, a, h, b):
        raise RequestBlocked("path is outside the approved scope")
    assert run_one(CommonPathsCheck(), scan_for(blocked)).outcome == Outcome.SKIPPED


# ---------------- old versions ----------------

V2 = [{"method": "GET", "path": "/api/v2/users/{id}"}, {"method": "GET", "path": "/api/v2/orders"}]


def test_old_version_reachable_is_medium_suspected():
    scan = scan_for(site({"/api/v1/orders": 200}), endpoints=V2)
    rep = run_one(OldVersionsCheck(), scan)
    assert rep.outcome == Outcome.FINDING and len(rep.findings) == 1
    f = rep.findings[0]
    assert f.severity == Severity.MEDIUM and f.status == FindingStatus.SUSPECTED
    assert f.endpoint == "GET /api/v1/orders"
    assert f.evidence["current_version"] == 2 and f.evidence["old_version"] == 1


def test_id_placeholder_is_filled_for_the_old_url():
    scan = scan_for(site({"/api/v1/users/1": 200}), endpoints=V2[:1])
    assert run_one(OldVersionsCheck(), scan).outcome == Outcome.FINDING


def test_retired_old_versions_pass():
    rep = run_one(OldVersionsCheck(), scan_for(site({"/api/v1/orders": 410}), endpoints=V2))
    assert rep.outcome == Outcome.PASSED


def test_401_on_old_version_is_not_a_finding():
    rep = run_one(OldVersionsCheck(), scan_for(site({"/api/v1/orders": 401}), endpoints=V2))
    assert rep.outcome == Outcome.PASSED


def test_catch_all_server_is_not_reported_for_versions():
    rep = run_one(OldVersionsCheck(), scan_for(lambda *a: R(200, "x"), endpoints=V2))
    assert rep.outcome == Outcome.SKIPPED and not rep.findings


def test_v1_endpoints_have_no_older_version_so_skipped():
    scan = scan_for(site({}), endpoints=[{"method": "GET", "path": "/api/v1/books"}])
    assert run_one(OldVersionsCheck(), scan).outcome == Outcome.SKIPPED and scan.calls == []


def test_v3_checks_v2_then_v1_and_stops_at_first_hit():
    scan = scan_for(site({"/v2/items": 200, "/v1/items": 200}),
                    endpoints=[{"method": "GET", "path": "/v3/items"}])
    rep = run_one(OldVersionsCheck(), scan)
    assert [f.evidence["old_version"] for f in rep.findings] == [2]


def test_version_number_in_other_text_is_not_a_version():
    scan = scan_for(site({}), endpoints=[{"method": "GET", "path": "/devices/v2x/list"}])
    assert run_one(OldVersionsCheck(), scan).outcome == Outcome.SKIPPED


def test_old_version_limits_and_get_only_with_account():
    eps = [{"method": "GET", "path": "/v2/e%d" % i} for i in range(8)]
    scan = scan_for(site({}), endpoints=eps, accounts={"user_a": object()})
    run_one(OldVersionsCheck(), scan)
    assert {c["method"] for c in scan.calls} == {"GET"}
    assert {c["account"] for c in scan.calls} == {"user_a"}
    assert len(scan.calls) <= MAX_OLD_VERSION_ENDPOINTS * 3


def test_list_and_category():
    assert [c.id for c in INVENTORY_CHECKS] == ["inventory_common_paths", "inventory_old_versions"]
    assert all(c.category == "Inventory" for c in INVENTORY_CHECKS)


def test_through_the_gate():
    target = make_target("http://api.example.com/", V2)

    def reply(request):
        live = {"/api/v1/orders", "/admin"}
        return httpx.Response(200 if request.url.path in live else 404, text="x")
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP).mock(side_effect=reply)
        scan = run_scan_with_respx(mock, INVENTORY_CHECKS, target)
    assert [r.outcome for r in scan.results] == [Outcome.FINDING, Outcome.FINDING]
