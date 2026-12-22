import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.core.safety_gate import RequestBlocked
from app.scanner.injection_checks import (
    INJECTION_CHECKS, CommandInjectionCheck, NoSqlInjectionCheck,
    PathTraversalCheck, SstiCheck,
)
from app.scanner.payloads import MATH_RESULT
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from tests.helpers import (
    FakeProvider, FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks,
    run_scan_with_respx,
)

LAB_FN = "app.scanner.injection_checks._lab_http_allowed"
GET_EPS = [{"method": "GET", "path": "/search", "params": ["q"]}]
PASSWD = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


@pytest.fixture
def lab_on(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: True)


def q(url, name="q"):
    return parse_qs(urlsplit(url).query).get(name, [""])[0]


def scan_for(handler, endpoints=GET_EPS, url="http://api.example.com/", accounts=None):
    return FakeScan(handler, url=url, endpoints=endpoints, accounts=accounts or {})


def one(check_cls, scan):
    rep = run_checks(scan, [check_cls()])[0]
    return rep


# ---------------- command injection ----------------

def calc_cmd(method, url, account, headers, body):
    v = q(url)
    return R(200, "result: " + (MATH_RESULT if "$((8123*7919))" in v else "nothing"))


def reflect_only(method, url, account, headers, body):
    return R(200, "you searched for: " + q(url))          # repeats the payload text


def test_command_injection_vulnerable_is_found_once():
    scan = scan_for(calc_cmd)
    rep = one(CommandInjectionCheck, scan)
    assert rep.outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.severity == Severity.HIGH and f.confidence == Confidence.MEDIUM
    assert f.status == FindingStatus.SUSPECTED and f.endpoint == "GET /search"
    assert "semicolon" in f.title
    assert len(scan.calls) == 2                       # baseline + first payload: stops at once


def test_command_injection_ignores_a_server_that_only_repeats_the_input():
    scan = scan_for(reflect_only)
    assert one(CommandInjectionCheck, scan).outcome == Outcome.PASSED
    assert not scan.findings


def test_number_already_in_the_normal_answer_is_not_a_sign():
    scan = scan_for(lambda m, u, a, h, b: R(200, "total " + MATH_RESULT))
    assert one(CommandInjectionCheck, scan).outcome == Outcome.PASSED


def test_endpoint_needing_login_is_skipped_after_the_baseline():
    scan = scan_for(lambda m, u, a, h, b: R(401))
    rep = one(CommandInjectionCheck, scan)
    assert rep.outcome == Outcome.SKIPPED and len(scan.calls) == 1


def test_only_get_requests():
    scan = scan_for(calc_cmd)
    run_checks(scan, [CommandInjectionCheck(), SstiCheck(), PathTraversalCheck()])
    assert all(c["method"] == "GET" and c["json"] is None for c in scan.calls)


def test_gate_blocked_request_is_skipped_but_budget_stops_the_check():
    def blocked(method, url, account, headers, body):
        if q(url) == "1":
            return R(200, "ok")
        raise RequestBlocked("path is outside the approved scope")
    scan = scan_for(blocked)
    rep = one(CommandInjectionCheck, scan)
    assert rep.outcome == Outcome.PASSED and "blocked by the gate" in rep.message

    def budget(method, url, account, headers, body):
        if q(url) == "1":
            return R(200, "ok")
        raise RequestBlocked("request budget used up")
    with pytest.raises(RequestBlocked):
        one(CommandInjectionCheck, scan_for(budget))


# ---------------- template injection ----------------

def test_ssti_vulnerable_is_found():
    def engine(method, url, account, headers, body):
        v = q(url)
        return R(200, "hello " + (MATH_RESULT if v == "{{8123*7919}}" else v))
    scan = scan_for(engine)
    assert one(SstiCheck, scan).outcome == Outcome.FINDING
    assert "double braces" in scan.findings[0].title
    assert "template" in scan.findings[0].title


def test_ssti_safe_server_that_repeats_input_passes():
    assert one(SstiCheck, scan_for(reflect_only)).outcome == Outcome.PASSED


# ---------------- path traversal ----------------

def passwd_server(method, url, account, headers, body):
    v = q(url)
    return R(200, PASSWD) if "etc/passwd" in v.replace("%2f", "/") else R(200, "ok")


def test_traversal_vulnerable_is_found_and_file_content_is_never_stored():
    scan = scan_for(passwd_server)
    assert one(PathTraversalCheck, scan).outcome == Outcome.FINDING
    f = scan.findings[0]
    assert "root:x:0:0" not in str(f.evidence) and "daemon" not in str(f.evidence)
    assert f.evidence["response"]["body"] == "[file content is not stored]"
    assert "root:x:0:0" not in json.dumps(f.to_dict())


def test_traversal_windows_file_signature():
    def win(method, url, account, headers, body):
        return R(200, "; for 16-bit app support\n[fonts]\n") if "win.ini" in q(url) else R(200, "ok")
    assert one(PathTraversalCheck, scan_for(win)).outcome == Outcome.FINDING


def test_traversal_safe_server_passes():
    scan = scan_for(lambda m, u, a, h, b: R(400, "bad file name") if "etc" in q(u) else R(200, "ok"))
    assert one(PathTraversalCheck, scan).outcome == Outcome.PASSED


def test_traversal_signature_already_in_normal_answer_is_ignored():
    assert one(PathTraversalCheck, scan_for(lambda m, u, a, h, b: R(200, PASSWD))).outcome == Outcome.PASSED


# ---------------- NoSQL ----------------

LOGIN = [{"method": "POST", "path": "/login",
          "json": {"email": "alice@example.test", "password": "pw-not-real", "remember": True}}]


def login_server(mode):
    def handler(method, url, account, headers, body):
        pw = body.get("password")
        if isinstance(pw, dict):
            if mode == "vulnerable":
                return R(200, '{"token": "abcdefgh12345678"}')
            if mode == "db_error":
                return R(500, "MongoServerError: unknown operator: $gt")
            return R(400, '{"error": "password must be a string"}')
        return R(401, '{"error": "bad login"}')
    return handler


def nosql_scan(handler, endpoints=LOGIN):
    return scan_for(handler, endpoints, url="http://127.0.0.1:5000/",
                    accounts={"user_a": FakeProvider("t")})


def test_nosql_login_bypass_is_found_and_token_is_masked(lab_on):
    scan = nosql_scan(login_server("vulnerable"))
    rep = one(NoSqlInjectionCheck, scan)
    assert rep.outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.severity == Severity.HIGH and f.status == FindingStatus.SUSPECTED
    assert f.evidence["field"] == "password" and "abcdefgh12345678" not in str(f.evidence)


def test_nosql_database_error_is_a_medium_finding(lab_on):
    scan = nosql_scan(login_server("db_error"))
    one(NoSqlInjectionCheck, scan)
    assert scan.findings[0].severity == Severity.MEDIUM and "database error" in scan.findings[0].title


def test_nosql_safe_validation_passes(lab_on):
    scan = nosql_scan(login_server("safe"))
    assert one(NoSqlInjectionCheck, scan).outcome == Outcome.PASSED and not scan.findings


def test_nosql_tests_password_and_email_but_not_booleans(lab_on):
    scan = nosql_scan(login_server("safe"))
    one(NoSqlInjectionCheck, scan)
    touched = {k for c in scan.calls for k, v in c["json"].items() if isinstance(v, dict)}
    assert touched == {"password", "email"}


def test_nosql_server_that_accepts_everything_is_not_called_a_bypass(lab_on):
    scan = nosql_scan(lambda m, u, a, h, b: R(200, '{"ok": true}'))
    assert one(NoSqlInjectionCheck, scan).outcome == Outcome.PASSED
    assert not scan.findings


def test_nosql_runs_on_the_lab_only(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: False)
    scan = nosql_scan(login_server("vulnerable"))
    rep = one(NoSqlInjectionCheck, scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []


def test_nosql_needs_an_endpoint_with_a_json_body(lab_on):
    scan = nosql_scan(login_server("vulnerable"), [{"method": "POST", "path": "/login"}])
    assert one(NoSqlInjectionCheck, scan).outcome == Outcome.SKIPPED and scan.calls == []


def test_nosql_request_count_is_small(lab_on):
    scan = nosql_scan(login_server("safe"))
    one(NoSqlInjectionCheck, scan)
    assert len(scan.calls) <= 2 * (1 + 2)             # 2 fields x (1 baseline + 2 operators)


# ---------------- full path through the safety gate ----------------

def gate_scan(handler):
    mock = new_mock()
    mock.route(host=PUBLIC_IP).mock(side_effect=handler)
    target = make_target("https://api.example.com/", GET_EPS)
    checks = [CommandInjectionCheck(), SstiCheck(), PathTraversalCheck()]
    return run_scan_with_respx(mock, checks, target)


def test_through_the_gate_vulnerable_and_safe():
    def vulnerable(request):
        v = request.url.params.get("q", "")
        return httpx.Response(200, text=MATH_RESULT if "$((8123*7919))" in v else "ok")
    scan = gate_scan(vulnerable)
    got = {r.check_id: r.outcome for r in scan.results}
    assert got["inject_command"] == Outcome.FINDING
    assert got["inject_ssti"] == got["inject_traversal"] == Outcome.PASSED

    safe = gate_scan(lambda request: httpx.Response(200, text="you searched: " + request.url.params.get("q", "")))
    assert {r.outcome for r in safe.results} == {Outcome.PASSED}
    # 1 shared baseline + 3 command + 4 template + 3 traversal payloads
    assert safe.ctx.requests_made == 1 + 3 + 4 + 3
