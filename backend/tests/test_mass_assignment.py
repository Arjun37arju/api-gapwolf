import json
from urllib.parse import urlsplit

import httpx
import pytest

from app.core.settings import settings
from app.scanner import mass_assignment
from app.scanner.mass_assignment import MASS_ASSIGNMENT_CHECKS, _landed
from app.scanner.payloads import MASS_ASSIGNMENT_FIELDS
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from app.services.auth_providers import _lab_http_allowed as REAL_LAB_RULE
from app.services.auth_token_providers import BearerTokenProvider
from tests.helpers import (
    FakeProvider, FakeScan, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

LAB_FN = "app.scanner.mass_assignment._lab_http_allowed"
PUT_USER = [{"method": "PUT", "path": "/users/{id}"}]
CHECK = MASS_ASSIGNMENT_CHECKS


@pytest.fixture(autouse=True)
def lab_on(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: True)


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


class UserApi:
    """A tiny fake API with one user. `mode` decides how PUT/PATCH behaves."""

    def __init__(self, mode, start=None):
        self.mode = mode
        self.user = start or {"id": 1, "username": "alice", "role": "user",
                              "is_admin": False}

    def __call__(self, method, url, account, headers, body):
        if urlsplit(url).path != "/users/1":
            return R(404)
        if method == "GET":
            return R(200, json.dumps(self.user))
        if self.mode == "forbidden":
            return R(403)
        if self.mode == "needs_body":
            return R(422, '{"detail": "username required"}')
        if self.mode == "vulnerable":
            self.user.update(body)
            return R(200, json.dumps(self.user))
        if self.mode == "echo_only":  # echoes the body but saves nothing
            return R(200, json.dumps({**self.user, **body}))
        if self.mode == "safe":       # allow-list: only username may change
            if "username" in body:
                self.user["username"] = body["username"]
            return R(200, json.dumps(self.user))
        raise AssertionError(self.mode)


def scan_for(handler, endpoints=PUT_USER):
    return FakeScan(handler, endpoints=endpoints, accounts={"user_a": FakeProvider("t")})


def test_vulnerable_put_is_confirmed_high():
    scan = scan_for(UserApi("vulnerable"))
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.severity == Severity.HIGH and f.confidence == Confidence.HIGH
    assert f.status == FindingStatus.CONFIRMED
    assert f.category == "Mass assignment"
    assert f.endpoint == "PUT /users/{id}"
    assert {"role", "is_admin"} <= set(f.evidence["persisted_fields"])
    assert f.fix and f.impact


def test_safe_allow_list_passes():
    scan = scan_for(UserApi("safe"))
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.PASSED
    assert not scan.findings


def test_reply_echo_without_saving_is_only_suspected():
    scan = scan_for(UserApi("echo_only"))
    run_checks(scan, CHECK)
    f = scan.findings[0]
    assert f.status == FindingStatus.SUSPECTED
    assert f.severity == Severity.MEDIUM
    assert f.evidence["persisted_fields"] == []
    assert "check by hand" in f.impact


def test_fields_that_were_already_set_are_not_a_finding():
    already = {"id": 1, "username": "alice", **MASS_ASSIGNMENT_FIELDS}
    scan = scan_for(UserApi("safe", start=already))
    assert run_checks(scan, CHECK)[0].outcome == Outcome.PASSED
    assert not scan.findings


def test_forbidden_write_passes():
    scan = scan_for(UserApi("forbidden"))
    assert run_checks(scan, CHECK)[0].outcome == Outcome.PASSED


def test_rejected_body_needs_manual_check_and_says_why():
    scan = scan_for(UserApi("needs_body"))
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.MANUAL
    assert "valid 'json' body" in rep.message


def test_register_style_endpoint_with_random_user_and_verify_path():
    """POST creates a user; a separate debug list shows the stored flags."""
    users = [{"username": "someone-else", "admin": True, "role": "admin"}]

    def api(method, url, account, headers, body):
        path = urlsplit(url).path
        if method == "POST" and path == "/users/register":
            users.append({"username": body["username"],
                          **{k: v for k, v in body.items() if k in ("admin", "role")}})
            return R(200, '{"status": "success"}')  # reply shows nothing
        if method == "GET" and path == "/users/debug":
            return R(200, json.dumps({"users": users}))
        return R(404)

    endpoints = [{"method": "POST", "path": "/users/register",
                  "json": {"username": "t-{rand}", "password": "x"},
                  "verify_path": "/users/debug"}]
    scan = scan_for(api, endpoints)
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.status == FindingStatus.CONFIRMED
    assert set(f.evidence["persisted_fields"]) == {"admin", "role"}
    name = users[-1]["username"]
    assert name.startswith("t-") and len(name) == 10      # random per test


def test_other_peoples_rows_do_not_count_as_proof():
    users = [{"username": "someone-else", "admin": True, "role": "admin"}]

    def api(method, url, account, headers, body):
        path = urlsplit(url).path
        if method == "POST":
            users.append({"username": body["username"]})   # extra fields ignored
            return R(200, "{}")
        return R(200, json.dumps({"users": users})) if path == "/users/debug" else R(404)

    endpoints = [{"method": "POST", "path": "/users/register",
                  "json": {"username": "t-{rand}"}, "verify_path": "/users/debug"}]
    scan = scan_for(api, endpoints)
    assert run_checks(scan, CHECK)[0].outcome == Outcome.PASSED


def test_post_location_header_is_used_for_the_follow_up_read():
    store = {}

    def api(method, url, account, headers, body):
        path = urlsplit(url).path
        if method == "POST" and path == "/items":
            store["item"] = dict(body)
            return R(201, "{}", {"Location": "/items/9"})
        if method == "GET" and path == "/items/9":
            return R(200, json.dumps(store["item"]))
        return R(404)

    scan = scan_for(api, [{"method": "POST", "path": "/items", "json": {"name": "x"}}])
    run_checks(scan, CHECK)
    assert scan.findings and scan.findings[0].status == FindingStatus.CONFIRMED


def test_nothing_is_sent_outside_the_lab(monkeypatch):
    monkeypatch.setattr(LAB_FN, lambda url: False)
    scan = scan_for(UserApi("vulnerable"))
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.SKIPPED and "lab" in rep.message
    assert scan.calls == []


def test_no_write_endpoint_is_skipped():
    scan = scan_for(UserApi("vulnerable"), [{"method": "GET", "path": "/users/{id}"}, "/health"])
    assert run_checks(scan, CHECK)[0].outcome == Outcome.SKIPPED
    assert scan.calls == []


def test_unknown_id_asks_for_adapter_setting(monkeypatch):
    monkeypatch.setattr(mass_assignment, "OWN_OBJECT_IDS", {})
    scan = scan_for(UserApi("vulnerable"))
    rep = run_checks(scan, CHECK)[0]
    assert rep.outcome == Outcome.MANUAL and "OWN_OBJECT_IDS" in rep.message
    assert scan.calls == []


def test_only_small_write_traffic_and_no_delete():
    endpoints = [{"method": m, "path": "/users/{id}"} for m in ("PUT", "PATCH", "POST")]
    scan = scan_for(UserApi("vulnerable"), endpoints)
    run_checks(scan, CHECK)
    assert {c["method"] for c in scan.calls} <= {"GET", "PUT", "PATCH", "POST"}
    assert len(scan.calls) <= 3 * len(endpoints)


def test_true_is_not_the_same_as_one():
    assert _landed({"a": 1}, None, {"a": True}) == {}
    assert _landed({"a": True}, None, {"a": True}) == {"a": True}
    assert _landed({"x": [{"id": "ab12", "a": True}, {"id": "zz", "a": True}]},
                   "ab12", {"a": True}) == {"a": True}
    assert _landed({"x": [{"id": "zz", "a": True}]}, "ab12", {"a": True}) == {}


# ---------- full path: ScanManager + real safety gate + respx ----------

LAB_URL = "http://127.0.0.1:" + str(settings.lab_port) + "/"


def lab_scan(monkeypatch, mode):
    monkeypatch.setattr(LAB_FN, REAL_LAB_RULE)  # the real rule, not the unit-test switch
    monkeypatch.setattr(settings, "allow_lab_exception", True)
    api = UserApi(mode)
    mock = new_mock()

    def handler(request):
        body = json.loads(request.content) if request.content else None
        r = api(request.method, str(request.url), None, dict(request.headers), body)
        return httpx.Response(r.status_code, text=r.text)

    mock.route(host="127.0.0.1").mock(side_effect=handler)
    target = make_target(LAB_URL, PUT_USER)
    accounts = {"user_a": BearerTokenProvider("lab-token-user-a")}
    return run_scan_with_respx(mock, CHECK, target, accounts), api


def test_through_the_gate_on_the_lab_vulnerable(monkeypatch):
    scan, api = lab_scan(monkeypatch, "vulnerable")
    assert scan.results[0].outcome == Outcome.FINDING
    assert scan.findings[0].status == FindingStatus.CONFIRMED
    assert scan.ctx.requests_made == 3            # GET before, PUT, GET after
    assert "lab-token-user-a" not in str(scan.to_dict())


def test_through_the_gate_on_the_lab_safe(monkeypatch):
    scan, api = lab_scan(monkeypatch, "safe")
    assert scan.results[0].outcome == Outcome.PASSED
    assert not scan.findings


def test_real_lab_rule_skips_when_lab_exception_is_off(monkeypatch):
    monkeypatch.setattr(LAB_FN, REAL_LAB_RULE)
    mock = new_mock()
    route = mock.route(host="93.184.216.34").mock(return_value=httpx.Response(200))
    target = make_target("https://api.example.com/api", PUT_USER)
    scan = run_scan_with_respx(mock, CHECK, target,
                               {"user_a": BearerTokenProvider("some-token-value")})
    assert scan.results[0].outcome == Outcome.SKIPPED
    assert route.call_count == 0
