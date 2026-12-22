import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.scanner.payloads import HUGE_BODY_BYTES, NESTED_DEPTH, PAGINATION_HUGE
from app.scanner.resource_checks import (
    RESOURCE_CHECKS, BodySizeCheck, PaginationAbuseCheck, _count_items,
)
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from tests.helpers import (
    FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

LAB_FN = "app.scanner.resource_checks._lab_http_allowed"
LIST_EPS = [{"method": "GET", "path": "/items"}]
WRITE_EPS = [{"method": "POST", "path": "/items"}]


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


@pytest.fixture
def lab_on(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: True)


def param(url, name):
    return parse_qs(urlsplit(url).query).get(name, [None])[0]


def items(n):
    return json.dumps([{"id": i} for i in range(n)])


def scan_for(handler, endpoints=LIST_EPS, accounts=None):
    return FakeScan(handler, url="http://api.example.com/", endpoints=endpoints,
                    accounts=accounts or {})


def run_one(check, scan):
    return run_checks(scan, [check])[0]


# ---------------- helpers ----------------

def test_count_items_bare_list_and_wrapped_list():
    assert _count_items([1, 2, 3]) == 3
    assert _count_items({"data": [1, 2], "other": [1, 2, 3, 4]}) == 4
    assert _count_items({"a": 1}) == 0
    assert _count_items("text") == 0


# ---------------- pagination ----------------

def uncapped(method, url, account, headers, body):
    n = int(param(url, "limit") or 10)
    return R(200, items(min(n, 5000)))


def capped(method, url, account, headers, body):
    n = int(param(url, "limit") or 10)
    return R(200, items(min(n, 50)))


def refuses(method, url, account, headers, body):
    if param(url, "limit"):
        return R(400, '{"error": "limit too large"}')
    return R(200, items(10))


def test_pagination_uncapped_is_found():
    scan = scan_for(uncapped)
    rep = run_one(PaginationAbuseCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.MEDIUM and f.confidence == Confidence.MEDIUM
    assert f.status == FindingStatus.SUSPECTED
    assert f.endpoint == "GET /items"
    assert f.evidence["items_huge"] == 5000 and f.evidence["items_normal"] == 10
    assert f.evidence["parameter"] == "limit"


def test_pagination_sends_the_huge_value_once_with_a_baseline_first():
    scan = scan_for(uncapped)
    run_one(PaginationAbuseCheck(), scan)
    assert len(scan.calls) == 2
    assert param(scan.calls[0]["url"], "limit") is None
    assert param(scan.calls[1]["url"], "limit") == str(PAGINATION_HUGE)
    assert all(c["method"] == "GET" for c in scan.calls)


def test_pagination_capped_passes():
    rep = run_one(PaginationAbuseCheck(), scan_for(capped))
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_pagination_refused_with_400_passes():
    rep = run_one(PaginationAbuseCheck(), scan_for(refuses))
    assert rep.outcome == Outcome.PASSED


def test_pagination_ignores_a_param_that_changes_nothing():
    # 200 items every time: the parameter is not used, so nothing is abusable
    rep = run_one(PaginationAbuseCheck(),
                  scan_for(lambda *a: R(200, items(200))))
    assert rep.outcome == Outcome.PASSED


def test_pagination_small_lists_are_not_reported():
    def small(method, url, account, headers, body):
        return R(200, items(60 if param(url, "limit") else 10))
    rep = run_one(PaginationAbuseCheck(), scan_for(small))
    assert rep.outcome == Outcome.PASSED


def test_pagination_cut_by_response_cap_is_found():
    def big(method, url, account, headers, body):
        r = R(200, "[" + "1," * 50)
        r.truncated = bool(param(url, "limit"))
        return r
    rep = run_one(PaginationAbuseCheck(), scan_for(big))
    assert rep.outcome == Outcome.FINDING
    assert rep.findings[0].evidence["cut_by_response_cap"] is True


def test_pagination_server_error_is_manual_low_not_a_vuln():
    def boom(method, url, account, headers, body):
        return R(500, "oops") if param(url, "limit") else R(200, items(5))
    rep = run_one(PaginationAbuseCheck(), scan_for(boom))
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.status == FindingStatus.MANUAL and f.severity == Severity.LOW


def test_pagination_error_on_both_requests_is_not_blamed_on_the_param():
    rep = run_one(PaginationAbuseCheck(), scan_for(lambda *a: R(500, "down")))
    assert rep.outcome != Outcome.FINDING


def test_pagination_needs_login_is_skipped_not_passed():
    rep = run_one(PaginationAbuseCheck(), scan_for(lambda *a: R(401, "no")))
    assert rep.outcome == Outcome.SKIPPED
    assert "user_a" in rep.message


def test_pagination_uses_the_endpoints_own_page_size_parameter():
    def per_page(method, url, account, headers, body):
        n = int(param(url, "per_page") or 10)
        return R(200, items(min(n, 5000)))
    eps = [{"method": "GET", "path": "/items", "params": ["per_page", "q"]}]
    scan = scan_for(per_page, endpoints=eps)
    rep = run_one(PaginationAbuseCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    assert "per_page=" + str(PAGINATION_HUGE) in scan.calls[1]["url"]


def test_pagination_skips_id_paths_public_paths_and_writes():
    eps = [{"method": "GET", "path": "/items/{id}"},
           {"method": "GET", "path": "/login"},
           {"method": "POST", "path": "/items"}]
    scan = scan_for(uncapped, endpoints=eps)
    rep = run_one(PaginationAbuseCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []


def test_pagination_tests_at_most_three_endpoints():
    eps = [{"method": "GET", "path": "/a%d" % i} for i in range(8)]
    scan = scan_for(uncapped, endpoints=eps)
    run_one(PaginationAbuseCheck(), scan)
    assert len(scan.calls) == 6          # 3 endpoints x (baseline + huge)


def test_pagination_uses_user_a_account_when_present():
    scan = scan_for(uncapped, accounts={"user_a": object()})
    run_one(PaginationAbuseCheck(), scan)
    assert {c["account"] for c in scan.calls} == {"user_a"}


# ---------------- body size (lab only) ----------------

def accepts(method, url, account, headers, body):
    return R(201, '{"ok": true}')


def strict(method, url, account, headers, body):
    return R(413, "too large")


def test_body_size_is_skipped_outside_the_lab():
    scan = scan_for(accepts, endpoints=WRITE_EPS)
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []


def test_body_size_accepting_server_is_found_low(lab_on):
    scan = scan_for(accepts, endpoints=WRITE_EPS)
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.LOW and f.confidence == Confidence.LOW
    assert f.status == FindingStatus.SUSPECTED
    assert f.endpoint == "POST /items"


def test_body_size_strict_server_passes(lab_on):
    scan = scan_for(strict, endpoints=WRITE_EPS)
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_body_size_sends_one_big_body_and_one_nested_body(lab_on):
    scan = scan_for(strict, endpoints=WRITE_EPS)
    run_one(BodySizeCheck(), scan)
    assert len(scan.calls) == 2
    big, deep = scan.calls[0]["content"], scan.calls[1]["content"]
    assert HUGE_BODY_BYTES <= len(big) < HUGE_BODY_BYTES + 100
    assert deep == b"[" * NESTED_DEPTH + b"]" * NESTED_DEPTH
    assert all(c["headers"]["Content-Type"] == "application/json" for c in scan.calls)
    assert all(c["method"] == "POST" for c in scan.calls)


def test_body_size_junk_body_has_no_real_data(lab_on):
    scan = scan_for(strict, endpoints=WRITE_EPS)
    run_one(BodySizeCheck(), scan)
    body = scan.calls[0]["content"].decode()
    assert set(body.replace('{"api_gapwolf_test": "', "").rstrip('"}')) == {"A"}


def test_body_size_nested_500_is_manual_low(lab_on):
    scan = scan_for(None, endpoints=WRITE_EPS)

    def handler(method, url, account, headers, body):
        nested = scan.calls[-1]["content"].startswith(b"[[")
        return R(500, "RecursionError") if nested else R(413, "too large")
    scan.handler = handler
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.status == FindingStatus.MANUAL and "nested" in f.title.lower()


def test_body_size_large_500_is_manual_low(lab_on):
    scan = scan_for(lambda *a: R(500, "boom"), endpoints=WRITE_EPS)
    rep = run_one(BodySizeCheck(), scan)
    assert {f.status for f in rep.findings} == {FindingStatus.MANUAL}


def test_body_size_404_405_skip_the_endpoint(lab_on):
    scan = scan_for(lambda *a: R(405, "no"), endpoints=WRITE_EPS)
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED
    assert len(scan.calls) == 1          # no nested request after a 405


def test_body_size_never_sends_get_or_delete(lab_on):
    eps = [{"method": "GET", "path": "/items"}, {"method": "DELETE", "path": "/items/{id}"}]
    scan = scan_for(accepts, endpoints=eps)
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []


def test_body_size_limits_to_two_endpoints(lab_on):
    eps = [{"method": "POST", "path": "/a%d" % i} for i in range(6)]
    scan = scan_for(strict, endpoints=eps)
    run_one(BodySizeCheck(), scan)
    assert len(scan.calls) == 4


def test_body_size_plain_string_endpoints_are_ignored(lab_on):
    scan = scan_for(accepts, endpoints=["/items"])
    assert run_one(BodySizeCheck(), scan).outcome == Outcome.SKIPPED


def test_resource_checks_list():
    assert [c.id for c in RESOURCE_CHECKS] == ["resource_pagination", "resource_body_size"]
    assert all(c.category == "Resource consumption" for c in RESOURCE_CHECKS)


# ---------------- through the real safety gate ----------------

def test_pagination_through_the_gate_with_respx():
    target = make_target("http://api.example.com/", LIST_EPS)
    with new_mock() as mock:
        def reply(request):
            n = int(parse_qs(request.url.query.decode()).get("limit", ["10"])[0])
            return httpx.Response(200, json=[{"id": i} for i in range(min(n, 3000))])
        mock.route(host=PUBLIC_IP, method="GET").mock(side_effect=reply)
        scan = run_scan_with_respx(mock, [PaginationAbuseCheck()], target)
    assert scan.results[0].outcome == Outcome.FINDING


def test_pagination_response_cap_is_reported_through_the_gate():
    target = make_target("http://api.example.com/", LIST_EPS)
    with new_mock() as mock:
        def reply(request):
            if b"limit=" in request.url.query:
                return httpx.Response(200, content=b"[" + b"1," * 700_000 + b"1]")
            return httpx.Response(200, json=[1, 2, 3])
        mock.route(host=PUBLIC_IP, method="GET").mock(side_effect=reply)
        scan = run_scan_with_respx(mock, [PaginationAbuseCheck()], target)
    assert scan.results[0].outcome == Outcome.FINDING
    assert scan.findings[0].evidence["cut_by_response_cap"] is True


def test_body_size_large_body_500_alone_is_reported_as_a_large_body_issue(lab_on):
    scan = scan_for(None, endpoints=WRITE_EPS)

    def handler(method, url, account, headers, body):
        nested = scan.calls[-1]["content"].startswith(b"[[")
        return R(200, "ok-nested-fine") if nested else R(500, "boom")
    scan.handler = handler
    rep = run_one(BodySizeCheck(), scan)
    assert [f.title for f in rep.findings] == ["Server error on a large request body"]
    assert rep.findings[0].status == FindingStatus.MANUAL


def test_body_size_delete_is_never_sent_even_without_an_id(lab_on):
    scan = scan_for(accepts, endpoints=[{"method": "DELETE", "path": "/items"}])
    rep = run_one(BodySizeCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []
