import json

import httpx
import pytest

from app.scanner import jwt_tools
from app.scanner.auth_checks import NoTokenCheck
from app.scanner.jwt_checks import JWT_CHECKS
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from app.services.auth_token_providers import BearerTokenProvider
from tests.helpers import (
    FakeProvider, FakeScan, PUBLIC_IP, R, make_jwt, make_target, new_mock,
    run_checks, run_scan_with_respx,
)

VALID = make_jwt({"sub": "user-1", "exp": 4102444800})
ENDPOINTS = ["/api/orders", "/api/info"]          # /api/info is open on purpose
IDS = ["jwt_alg_none", "jwt_tampered_payload", "jwt_stripped_signature", "jwt_no_expiry"]


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def bearer(headers):
    return headers.get("Authorization", "").removeprefix("Bearer ")


def server(accepts):
    """accepts(token) -> True/False. user_a (the real login) always works."""
    def handler(method, url, account, headers, body):
        if url.endswith("/api/info"):
            return R(200, "{}")
        if account == "user_a":
            return R(200, '{"orders": []}')
        token = bearer(headers)
        return R(200, '{"orders": []}') if token and accepts(token) else R(401)
    return handler


def strict(token):
    return token == VALID


def lenient(token):
    return True


def no_signature_check(token):          # reads the claims, never checks the signature
    parsed = jwt_tools.split_jwt(token)
    return parsed is not None and parsed[2] != ""


def alg_none_only(token):
    parsed = jwt_tools.split_jwt(token)
    return parsed is not None and parsed[0].get("alg") in ("none", "None") and parsed[2] == ""


def scan_for(handler, token=VALID, endpoints=ENDPOINTS):
    return FakeScan(handler, url="https://api.example.com/api", endpoints=endpoints,
                    accounts={"user_a": FakeProvider(token)})


def outcomes(reports):
    return dict(zip(IDS, [r.outcome for r in reports]))


def test_lenient_server_fails_every_forged_token_test():
    scan = scan_for(server(lenient))
    o = outcomes(run_checks(scan, JWT_CHECKS))
    assert o == {"jwt_alg_none": Outcome.FINDING, "jwt_tampered_payload": Outcome.FINDING,
                 "jwt_stripped_signature": Outcome.FINDING, "jwt_no_expiry": Outcome.PASSED}
    assert len(scan.findings) == 3
    assert all(f.severity == Severity.CRITICAL for f in scan.findings)
    assert all(f.status == FindingStatus.CONFIRMED and f.confidence == Confidence.HIGH
               for f in scan.findings)
    assert all(f.endpoint == "GET /api/orders" for f in scan.findings)
    assert all(f.fix and f.impact for f in scan.findings)


def test_strict_server_passes_everything():
    scan = scan_for(server(strict))
    assert set(outcomes(run_checks(scan, JWT_CHECKS)).values()) == {Outcome.PASSED}
    assert not scan.findings


def test_only_the_weak_spot_is_reported_when_signature_is_not_checked():
    scan = scan_for(server(no_signature_check))
    o = outcomes(run_checks(scan, JWT_CHECKS))
    assert o["jwt_tampered_payload"] == Outcome.FINDING
    assert o["jwt_alg_none"] == Outcome.PASSED
    assert o["jwt_stripped_signature"] == Outcome.PASSED


def test_alg_none_only():
    scan = scan_for(server(alg_none_only))
    o = outcomes(run_checks(scan, JWT_CHECKS))
    assert o["jwt_alg_none"] == Outcome.FINDING
    assert o["jwt_tampered_payload"] == Outcome.PASSED
    # stripped keeps alg=HS256, so a server that only allows alg=none refuses it
    assert o["jwt_stripped_signature"] == Outcome.PASSED


def test_forged_tokens_are_masked_in_evidence():
    scan = scan_for(server(lenient))
    run_checks(scan, JWT_CHECKS)
    text = str(scan.findings[0].evidence)
    sent = [c["headers"]["Authorization"] for c in scan.calls if c["headers"]]
    assert sent
    assert all(h.removeprefix("Bearer ") not in text for h in sent)
    assert VALID not in text


def test_token_without_exp_is_a_local_finding_with_claim_names_only():
    token = make_jwt({"sub": "user-1", "email": "alice@example.test"})
    scan = scan_for(server(lambda t: t == token), token=token)
    o = outcomes(run_checks(scan, JWT_CHECKS))
    assert o["jwt_no_expiry"] == Outcome.FINDING
    f = [x for x in scan.findings if "expiry" in x.title][0]
    assert f.severity == Severity.MEDIUM and f.confidence == Confidence.HIGH
    assert f.evidence["claims"] == ["email", "sub"]
    assert "alice@example.test" not in str(f.evidence)


def test_exp_as_text_or_bool_does_not_count():
    assert not jwt_tools.has_expiry({"exp": "4102444800"})
    assert not jwt_tools.has_expiry({"exp": True})
    assert jwt_tools.has_expiry({"exp": 4102444800})


def test_not_a_jwt_is_skipped_without_forging_anything():
    scan = scan_for(server(strict), token="lab-token-user-a")
    reps = run_checks(scan, JWT_CHECKS)
    assert all(r.outcome == Outcome.SKIPPED for r in reps)
    assert all("not a JWT" in r.message for r in reps)
    assert all(not c["headers"] for c in scan.calls)   # nothing forged was sent


def test_no_protected_endpoint_is_skipped():
    scan = scan_for(lambda m, u, a, h, b: R(200, "{}"))
    reps = run_checks(scan, JWT_CHECKS[:3])
    assert all(r.outcome == Outcome.SKIPPED for r in reps)


def test_missing_user_a_is_skipped_and_sends_nothing():
    scan = FakeScan(server(strict), endpoints=ENDPOINTS, accounts={})
    assert all(r.outcome == Outcome.SKIPPED for r in run_checks(scan, JWT_CHECKS))
    assert scan.calls == []


def test_unsigned_token_cannot_be_tampered():
    token = make_jwt({"sub": "1"}, signature="")
    scan = scan_for(server(lambda t: t == token), token=token)
    reps = run_checks(scan, JWT_CHECKS)
    assert reps[1].outcome == Outcome.SKIPPED and "no signature" in reps[1].message


def test_request_count_stays_small():
    endpoints = ["/api/a", "/api/b", "/api/c"]
    scan = scan_for(server(strict), endpoints=endpoints)
    run_checks(scan, JWT_CHECKS)
    # stops looking after 2 protected endpoints: 2 no-login baselines + 2 valid,
    # then per protected endpoint 2 alg-none + 1 tampered + 1 stripped
    assert len(scan.calls) == 2 + 2 + 2 * 4
    assert all(c["method"] == "GET" for c in scan.calls)


def test_baseline_is_shared_with_the_authentication_checks():
    scan = scan_for(server(strict))
    run_checks(scan, [NoTokenCheck(), *JWT_CHECKS])
    plain = [c for c in scan.calls if c["url"].endswith("/api/orders")
             and not c["headers"] and c["account"] is None]
    assert len(plain) == 1


# ---------- jwt_tools ----------

def test_split_jwt_rejects_junk():
    for junk in ["", None, "abc", "a.b", "a.b.c", "!!.!!.!!", "e30.e30.", 123]:
        assert jwt_tools.split_jwt(junk) is None or junk == "e30.e30."
    assert jwt_tools.split_jwt("e30.e30.")[2] == ""        # "{}" . "{}" . "" is JWT-shaped
    assert jwt_tools.split_jwt(make_jwt())[1]["sub"] == "1"


def test_forged_tokens_have_the_right_shape():
    t = make_jwt({"sub": "1"})
    none = jwt_tools.split_jwt(jwt_tools.forge_alg_none(t, "None"))
    assert none[0]["alg"] == "None" and none[1] == {"sub": "1"} and none[2] == ""
    stripped = jwt_tools.forge_stripped_signature(t)
    assert stripped.endswith(".") and stripped.rsplit(".", 1)[0] == t.rsplit(".", 1)[0]
    tampered = jwt_tools.forge_tampered_payload(t, "x", 1)
    assert tampered.split(".")[0] == t.split(".")[0]
    assert tampered.split(".")[2] == t.split(".")[2]
    assert jwt_tools.split_jwt(tampered)[1] == {"sub": "1", "x": 1}
    assert jwt_tools.forge_alg_none("junk") is None
    assert jwt_tools.forge_stripped_signature("junk") is None


# ---------- full path: ScanManager + real safety gate + respx ----------

def gate_scan(accepts):
    mock = new_mock()

    def handler(request):
        auth = request.headers.get("authorization", "")
        if request.url.path == "/api/info":
            return httpx.Response(200, json={})
        token = auth.removeprefix("Bearer ")
        return httpx.Response(200, json={"orders": []}) if token and accepts(token) \
            else httpx.Response(401)

    mock.route(host=PUBLIC_IP).mock(side_effect=handler)
    target = make_target("https://api.example.com/api", ENDPOINTS)
    return run_scan_with_respx(mock, JWT_CHECKS, target,
                               {"user_a": BearerTokenProvider(VALID)})


def test_through_the_gate_lenient_server():
    scan = gate_scan(lenient)
    got = {r.check_id: r.outcome for r in scan.results}
    assert got["jwt_alg_none"] == got["jwt_tampered_payload"] == Outcome.FINDING
    assert got["jwt_stripped_signature"] == Outcome.FINDING
    # 2 baselines, 1 valid, then ONE accepted forged token per check (it stops there)
    assert scan.ctx.requests_made == 2 + 1 + 3
    assert VALID not in json.dumps(scan.to_dict())    # real token never stored
    for f in scan.findings:
        assert f.evidence["request"]["headers"]["Authorization"].endswith("****")


def test_through_the_gate_strict_server():
    scan = gate_scan(strict)
    assert {r.outcome for r in scan.results} == {Outcome.PASSED}
    assert not scan.findings
