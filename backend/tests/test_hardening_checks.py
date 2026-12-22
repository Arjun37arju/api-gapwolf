import httpx
import pytest

from app.core.safety_gate import RequestBlocked
from app.scanner.hardening_checks import (
    HARDENING_CHECKS, CookieFlagsCheck, DebugEndpointsCheck, RiskyMethodsCheck,
    parse_cookies,
)
from app.scanner.payloads import DEBUG_PATHS
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from tests.helpers import (
    FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

EPS = [{"method": "GET", "path": "/users"}]


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def scan_for(handler, url="http://api.example.com/", endpoints=EPS, accounts=None):
    return FakeScan(handler, url=url, endpoints=endpoints, accounts=accounts or {})


def run_one(check, scan):
    return run_checks(scan, [check])[0]


def cookie_resp(*cookies):
    return lambda *a: R(200, "ok", {"Set-Cookie": ", ".join(cookies)})


# ---------------- cookie parsing ----------------

def test_parse_cookies_single_and_attributes():
    resp = R(200, "", {"Set-Cookie": "sid=abc123; Path=/; Secure; HttpOnly; SameSite=Lax"})
    assert parse_cookies(resp) == [("sid", {"path", "secure", "httponly", "samesite"}, "lax")]


def test_parse_cookies_expires_comma_is_not_a_split():
    resp = R(200, "", {"Set-Cookie": "a=1; Expires=Wed, 21 Oct 2026 07:28:00 GMT; Secure, b=2; HttpOnly"})
    names = [c[0] for c in parse_cookies(resp)]
    assert names == ["a", "b"]


def test_parse_cookies_none_and_empty():
    assert parse_cookies(R(200, "", {})) == []
    assert parse_cookies(R(200, "", {"Set-Cookie": ""})) == []


def test_parse_cookies_never_returns_values():
    out = parse_cookies(R(200, "", {"Set-Cookie": "sid=SECRETVALUE; HttpOnly"}))
    assert "SECRETVALUE" not in repr(out)


# ---------------- config_cookies ----------------

def test_cookie_session_without_flags_is_medium_on_https():
    scan = scan_for(cookie_resp("session=abc; Path=/"), url="https://api.example.com/")
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.MEDIUM and f.status == FindingStatus.SUSPECTED
    assert f.evidence["cookies"][0]["name"] == "session"
    assert set(f.evidence["cookies"][0]["missing"]) == {"Secure", "HttpOnly", "SameSite"}


def test_cookie_value_is_never_in_the_finding():
    scan = scan_for(cookie_resp("session=TOPSECRETVALUE; Path=/"), url="https://api.example.com/")
    rep = run_one(CookieFlagsCheck(), scan)
    assert "TOPSECRETVALUE" not in repr(rep.findings[0].to_dict())


def test_cookie_with_all_flags_passes():
    scan = scan_for(cookie_resp("session=abc; Secure; HttpOnly; SameSite=Strict"),
                    url="https://api.example.com/")
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_cookie_secure_flag_is_not_demanded_on_plain_http():
    scan = scan_for(cookie_resp("session=abc; HttpOnly; SameSite=Lax"))
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.outcome == Outcome.PASSED


def test_cookie_missing_httponly_on_http_still_found_and_notes_http():
    scan = scan_for(cookie_resp("session=abc; SameSite=Lax"))
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    assert "plain http" in rep.findings[0].impact


def test_cookie_non_session_name_missing_only_samesite_is_low():
    scan = scan_for(cookie_resp("theme=dark; Secure; HttpOnly"), url="https://api.example.com/")
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.findings[0].severity == Severity.LOW


def test_cookie_samesite_none_needs_secure():
    scan = scan_for(cookie_resp("theme=dark; HttpOnly; SameSite=None"),
                    url="http://api.example.com/")
    rep = run_one(CookieFlagsCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    assert any("SameSite=None" in m for m in rep.findings[0].evidence["cookies"][0]["missing"])


def test_cookie_no_cookies_is_skipped():
    rep = run_one(CookieFlagsCheck(), scan_for(lambda *a: R(200, "ok", {})))
    assert rep.outcome == Outcome.SKIPPED


def test_cookie_no_endpoints_is_skipped():
    rep = run_one(CookieFlagsCheck(), scan_for(lambda *a: R(200), endpoints=[]))
    assert rep.outcome in (Outcome.SKIPPED, Outcome.PASSED)
    assert not rep.findings


def test_cookie_only_get_is_sent():
    scan = scan_for(cookie_resp("session=abc"))
    run_one(CookieFlagsCheck(), scan)
    assert {c["method"] for c in scan.calls} == {"GET"}


# ---------------- config_methods ----------------

def allow(value):
    return lambda *a: R(200, "", {"Allow": value} if value is not None else {})


def test_methods_trace_offered_is_found_low():
    scan = scan_for(allow("GET, POST, TRACE, OPTIONS"))
    rep = run_one(RiskyMethodsCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.LOW and f.status == FindingStatus.SUSPECTED
    assert "TRACE" in f.title and "CONNECT" not in f.title


def test_methods_lower_case_and_spaces_are_handled():
    rep = run_one(RiskyMethodsCheck(), scan_for(allow("get,trace , connect")))
    assert "CONNECT, TRACE" in rep.findings[0].title


def test_methods_safe_allow_passes():
    rep = run_one(RiskyMethodsCheck(), scan_for(allow("GET, POST, OPTIONS")))
    assert rep.outcome == Outcome.PASSED


def test_methods_no_allow_header_is_skipped():
    rep = run_one(RiskyMethodsCheck(), scan_for(allow(None)))
    assert rep.outcome == Outcome.SKIPPED


def test_methods_scanner_sends_options_only_never_trace():
    scan = scan_for(allow("GET, TRACE"))
    run_one(RiskyMethodsCheck(), scan)
    assert {c["method"] for c in scan.calls} == {"OPTIONS"}


def test_methods_at_most_three_options_requests():
    eps = [{"method": "GET", "path": "/a%d" % i} for i in range(9)]
    scan = scan_for(allow("GET"), endpoints=eps)
    run_one(RiskyMethodsCheck(), scan)
    assert len(scan.calls) == 3


def test_methods_stops_after_the_first_risky_endpoint():
    eps = [{"method": "GET", "path": "/a"}, {"method": "GET", "path": "/b"}]
    scan = scan_for(allow("TRACE"), endpoints=eps)
    rep = run_one(RiskyMethodsCheck(), scan)
    assert len(rep.findings) == 1


# ---------------- config_debug ----------------

DOCS = '{"openapi": "3.0.0", "info": {}}'


def _site(pages, url):
    path = "/" + url.split("://", 1)[1].split("/", 1)[1]
    return R(200, pages[path]) if path in pages else R(404, "not found")


def test_debug_clean_site_passes():
    scan = scan_for(lambda m, u, a, h, b: R(404, "not found"))
    rep = run_one(DebugEndpointsCheck(), scan)
    assert rep.outcome == Outcome.PASSED
    assert len(scan.calls) == len(DEBUG_PATHS)


def test_debug_sends_no_login_and_only_get():
    scan = scan_for(lambda m, u, a, h, b: R(404, "x"), accounts={"user_a": object()})
    run_one(DebugEndpointsCheck(), scan)
    assert {c["account"] for c in scan.calls} == {None}
    assert {c["method"] for c in scan.calls} == {"GET"}


def test_debug_docs_are_one_low_finding():
    pages = {"/openapi.json": DOCS, "/docs": "<title>Swagger UI</title>"}
    rep = run_one(DebugEndpointsCheck(), scan_for(lambda m, u, a, h, b: _site(pages, u)))
    assert rep.outcome == Outcome.FINDING and len(rep.findings) == 1
    f = rep.findings[0]
    assert f.severity == Severity.LOW and f.status == FindingStatus.SUSPECTED
    assert "/docs" in f.title and "/openapi.json" in f.title


def test_debug_high_signature_is_confirmed_high():
    pages = {"/actuator/env": '{"activeProfiles": ["prod"], "propertySources": []}'}
    rep = run_one(DebugEndpointsCheck(), scan_for(lambda m, u, a, h, b: _site(pages, u)))
    f = rep.findings[0]
    assert f.severity == Severity.HIGH and f.status == FindingStatus.CONFIRMED
    assert f.confidence == Confidence.HIGH


def test_debug_medium_signature_is_suspected():
    pages = {"/server-status": "<h1>Apache Server Status for host</h1>"}
    rep = run_one(DebugEndpointsCheck(), scan_for(lambda m, u, a, h, b: _site(pages, u)))
    f = rep.findings[0]
    assert f.severity == Severity.MEDIUM and f.status == FindingStatus.SUSPECTED


def test_debug_git_head_found():
    pages = {"/.git/HEAD": "ref: refs/heads/main\n"}
    rep = run_one(DebugEndpointsCheck(), scan_for(lambda m, u, a, h, b: _site(pages, u)))
    assert ".git" in rep.findings[0].title


def test_debug_catch_all_200_site_is_not_reported():
    # Answers 200 with an ordinary page for every path: no signature, no finding
    rep = run_one(DebugEndpointsCheck(),
                  scan_for(lambda m, u, a, h, b: R(200, "<html>Welcome home</html>")))
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_debug_signature_on_a_404_is_ignored():
    rep = run_one(DebugEndpointsCheck(),
                  scan_for(lambda m, u, a, h, b: R(404, DOCS)))
    assert rep.outcome == Outcome.PASSED


def test_debug_paths_are_checked_at_the_origin_not_under_the_scope_path():
    scan = scan_for(lambda m, u, a, h, b: R(404, "x"), url="http://api.example.com/v1/api")
    run_one(DebugEndpointsCheck(), scan)
    assert scan.calls[0]["url"] == "http://api.example.com" + DEBUG_PATHS[0][0]


def test_debug_all_blocked_is_skipped():
    def blocked(m, u, a, h, b):
        raise RequestBlocked("path is outside the approved scope")
    rep = run_one(DebugEndpointsCheck(), scan_for(blocked))
    assert rep.outcome == Outcome.SKIPPED


def test_debug_some_blocked_still_reports_the_rest():
    def mixed(m, u, a, h, b):
        if u.endswith("/docs"):
            raise RequestBlocked("path is outside the approved scope")
        return R(404, "x")
    rep = run_one(DebugEndpointsCheck(), scan_for(mixed))
    assert rep.outcome == Outcome.PASSED and "outside the scope" in rep.message


def test_debug_budget_error_stops_the_check():
    def over(m, u, a, h, b):
        raise RequestBlocked("request budget used up")
    with pytest.raises(RequestBlocked):
        run_one(DebugEndpointsCheck(), scan_for(over))


def test_debug_every_signature_matches_its_own_sample_and_not_a_plain_page():
    import re
    samples = {
        "/docs": "Swagger UI", "/redoc": "<redoc spec-url>", "/openapi.json": '"openapi": "3.1"',
        "/swagger.json": '"swagger": "2.0"', "/swagger-ui.html": "swagger-ui-bundle",
        "/api-docs": '"openapi": "3"', "/actuator": '{"_links": {}}',
        "/actuator/env": '{"propertySources": []}', "/console": "Werkzeug Interactive Console",
        "/debug": "Traceback (most recent call last)", "/server-status": "Apache Server Status",
        "/metrics": "# HELP http_requests total\n", "/phpinfo.php": "PHP Version 8.2",
        "/.git/HEAD": "ref: refs/heads/main\n",
    }
    assert {p[0] for p in DEBUG_PATHS} == set(samples)
    for path, label, sig, severity, group in DEBUG_PATHS:
        assert re.search(sig, samples[path]), path
        assert not re.search(sig, "<html><body>Hello world</body></html>"), path
        assert severity in ("low", "medium", "high")


# ---------------- list and gate ----------------

def test_hardening_checks_list():
    assert [c.id for c in HARDENING_CHECKS] == ["config_cookies", "config_methods", "config_debug"]


def test_debug_through_the_gate_with_scope_at_the_root():
    target = make_target("http://api.example.com/", EPS)
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP, path="/openapi.json").mock(
            return_value=httpx.Response(200, text=DOCS))
        mock.route(host=PUBLIC_IP).mock(return_value=httpx.Response(404, text="nf"))
        scan = run_scan_with_respx(mock, [DebugEndpointsCheck()], target)
    assert scan.results[0].outcome == Outcome.FINDING


def test_debug_through_the_gate_with_a_sub_path_scope_is_skipped_not_failed():
    target = make_target("http://api.example.com/api/v1", EPS)
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP).mock(return_value=httpx.Response(404, text="nf"))
        scan = run_scan_with_respx(mock, [DebugEndpointsCheck()], target)
    assert scan.results[0].outcome == Outcome.SKIPPED


def test_methods_through_the_gate_sends_only_options():
    target = make_target("http://api.example.com/", EPS)
    seen = []

    def reply(request):
        seen.append(request.method)
        return httpx.Response(200, headers={"Allow": "GET, TRACE"})
    with new_mock() as mock:
        mock.route(host=PUBLIC_IP).mock(side_effect=reply)
        scan = run_scan_with_respx(mock, [RiskyMethodsCheck()], target)
    assert scan.results[0].outcome == Outcome.FINDING
    assert seen == ["OPTIONS"]
