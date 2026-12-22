"""A body built from the OpenAPI schema must reach the checks that need a valid body."""
import json
from urllib.parse import parse_qs, urlsplit

import pytest

from app.scanner.mass_assignment import MASS_ASSIGNMENT_CHECKS
from app.scanner.resource_checks import PaginationAbuseCheck
from app.schemas.findings import FindingStatus, Outcome
from app.services.openapi_import import parse_openapi
from tests.helpers import FakeProvider, FakeScan, R, run_checks

SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "Users", "version": "1"},
    "paths": {
        "/users/{id}": {
            "put": {
                "requestBody": {"content": {"application/json": {"schema": {
                    "type": "object", "required": ["username", "email"],
                    "properties": {
                        "username": {"type": "string"},
                        "email": {"type": "string", "format": "email"},
                    }}}}},
            }
        },
        "/items": {"get": {"parameters": [
            {"name": "per_page", "in": "query", "schema": {"type": "integer"}}]}},
    },
}


@pytest.fixture(autouse=True)
def lab_on(monkeypatch, tmp_path):
    monkeypatch.setattr("app.scanner.mass_assignment._lab_http_allowed", lambda url: True)
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def endpoints():
    return parse_openapi("spec.json", json.dumps(SPEC).encode())["endpoints"]


class StrictUserApi:
    """Answers 422 unless the body has the two required fields, like a real schema check."""

    def __init__(self):
        self.user = {"id": 1, "username": "alice", "email": "a@example.com", "role": "user"}

    def __call__(self, method, url, account, headers, body):
        if urlsplit(url).path != "/users/1":
            return R(404)
        if method == "GET":
            return R(200, json.dumps(self.user))
        if not isinstance(body, dict) or "username" not in body or "email" not in body:
            return R(422, '{"detail": "username and email required"}')
        self.user.update(body)
        return R(200, json.dumps(self.user))


def scan_with(eps):
    return FakeScan(StrictUserApi(), endpoints=eps, accounts={"user_a": FakeProvider("t")})


def test_import_builds_the_required_body_and_the_query_param():
    eps = {e["path"]: e for e in endpoints()}
    assert set(eps["/users/{id}"]["json"]) == {"username", "email"}
    assert "@" in eps["/users/{id}"]["json"]["email"]
    assert eps["/items"]["params"] == ["per_page"]


def test_without_a_schema_body_the_write_is_rejected_and_needs_a_manual_check():
    plain = [{"method": "PUT", "path": "/users/{id}"}]
    rep = run_checks(scan_with(plain), MASS_ASSIGNMENT_CHECKS)[0]
    assert rep.outcome != Outcome.FINDING


def test_with_the_schema_body_mass_assignment_is_confirmed():
    scan = scan_with([e for e in endpoints() if e["path"] == "/users/{id}"])
    rep = run_checks(scan, MASS_ASSIGNMENT_CHECKS)[0]
    assert rep.outcome == Outcome.FINDING
    assert rep.findings[0].status == FindingStatus.CONFIRMED
    sent = [c["json"] for c in scan.calls if c["method"] == "PUT"]
    assert sent and all("username" in b and "email" in b for b in sent)


def test_imported_param_name_is_used_for_the_page_size_test():
    def handler(method, url, account, headers, body):
        n = int(parse_qs(urlsplit(url).query).get("per_page", ["10"])[0])
        return R(200, json.dumps([{"i": i} for i in range(min(n, 4000))]))
    scan = FakeScan(handler, url="http://api.example.com/",
                    endpoints=[e for e in endpoints() if e["path"] == "/items"])
    rep = run_checks(scan, [PaginationAbuseCheck()])[0]
    assert rep.outcome == Outcome.FINDING
    assert "per_page=100000" in scan.calls[1]["url"]


def test_patch_endpoints_get_a_built_body_too():
    spec = {"openapi": "3.0.0", "info": {}, "paths": {"/u": {"patch": {"requestBody": {
        "content": {"application/json": {"schema": {
            "type": "object", "required": ["name"], "properties": {"name": {"type": "string"}}}}}}}}}}
    eps = parse_openapi("s.json", json.dumps(spec).encode())["endpoints"]
    assert set(eps[0]["json"]) == {"name"}
