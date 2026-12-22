from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.scanner.oauth_checks import (
    OAUTH_CHECKS, RedirectUriCheck, ScopeAbuseCheck, _variants,
)
from app.scanner.payloads import OAUTH_EVIL_HOST
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from app.services.auth_token_providers import OAuthClientCredentialsProvider
from tests.helpers import (
    FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks, run_scan_with_respx,
)

REGISTERED = "https://app.example.com/callback"
CFG = {"authorize_url": "https://auth.example.com/authorize",
       "client_id": "test-client", "redirect_uri": REGISTERED}


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def scan_for(handler, oauth=CFG):
    scan = FakeScan(handler, url="https://auth.example.com/")
    if oauth is not None:
        scan.target["oauth"] = dict(oauth)
    return scan


def run_one(check, scan):
    return run_checks(scan, [check])[0]


def uri_of(url):
    return parse_qs(urlsplit(url).query).get("redirect_uri", [""])[0]


def redirect(to):
    return R(302, "", {"Location": to + "?code=abc&state=api-gapwolf-state"})


def error():
    return R(400, '{"error": "invalid_request"}')


# ---------------- variants ----------------

def test_variants_all_point_at_the_reserved_example_name():
    vs = _variants(REGISTERED)
    assert len(vs) == 4
    for label, uri in vs:
        assert uri != REGISTERED
        if label == "path change":
            assert uri.startswith("https://app.example.com/")   # same host, other path
        else:
            assert OAUTH_EVIL_HOST in uri
    assert OAUTH_EVIL_HOST.endswith(".example")


def test_variants_userinfo_trick_keeps_the_registered_host_in_front():
    uri = dict(_variants(REGISTERED))["user info trick"]
    assert urlsplit(uri).hostname == OAUTH_EVIL_HOST
    assert uri.startswith("https://app.example.com@")


# ---------------- redirect_uri ----------------

def exact_match(method, url, account, headers, body):
    uri = uri_of(url)
    return redirect(uri) if uri == REGISTERED else error()


def no_validation(method, url, account, headers, body):
    uri = uri_of(url)
    return redirect(uri) if uri.startswith("http") else error()


def test_redirect_strict_server_passes():
    scan = scan_for(exact_match)
    rep = run_one(RedirectUriCheck(), scan)
    assert rep.outcome == Outcome.PASSED and not rep.findings
    assert len(scan.calls) == 5          # baseline + 4 look-alikes


def test_redirect_to_attacker_address_is_confirmed_high():
    scan = scan_for(no_validation)
    rep = run_one(RedirectUriCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.HIGH and f.confidence == Confidence.HIGH
    assert f.status == FindingStatus.CONFIRMED
    assert f.evidence["variant"] == "other domain"
    assert len(scan.calls) == 2          # stops at the first honored variant


def test_redirect_never_follows_or_contacts_the_attacker_host():
    scan = scan_for(no_validation)
    run_one(RedirectUriCheck(), scan)
    hosts = {urlsplit(c["url"]).hostname for c in scan.calls}
    assert hosts == {"auth.example.com"}
    assert {c["method"] for c in scan.calls} == {"GET"}


def test_redirect_sends_no_account_or_login():
    scan = scan_for(no_validation)
    run_one(RedirectUriCheck(), scan)
    assert {c["account"] for c in scan.calls} == {None}


def test_redirect_honored_only_for_the_evil_host_not_a_substring_match():
    # The server redirects to the evil name inside the query string only
    def odd(method, url, account, headers, body):
        uri = uri_of(url)
        if uri == REGISTERED:
            return redirect(uri)
        return R(302, "", {"Location": "https://app.example.com/?next=" + OAUTH_EVIL_HOST})
    rep = run_one(RedirectUriCheck(), scan_for(odd))
    assert not any(f.status == FindingStatus.CONFIRMED for f in rep.findings)


def test_redirect_lookalike_accepted_but_junk_refused_is_medium_suspected():
    def prefix_match(method, url, account, headers, body):
        uri = uri_of(url)
        if uri.startswith("https://app.example.com"):
            return R(200, "<html>consent page</html>")
        return error()
    rep = run_one(RedirectUriCheck(), scan_for(prefix_match))
    assert rep.outcome == Outcome.FINDING
    f = rep.findings[0]
    assert f.severity == Severity.MEDIUM and f.status == FindingStatus.SUSPECTED
    assert "may not be validated" in f.title


def test_redirect_server_that_answers_the_same_for_everything_is_manual():
    rep = run_one(RedirectUriCheck(), scan_for(lambda *a: R(200, "<html>login</html>")))
    assert rep.outcome == Outcome.MANUAL and not rep.findings


def test_redirect_registered_uri_refused_is_manual():
    rep = run_one(RedirectUriCheck(), scan_for(lambda *a: error()))
    assert rep.outcome == Outcome.MANUAL
    assert "400" in rep.message


def test_redirect_without_settings_is_skipped():
    scan = scan_for(exact_match, oauth=None)
    rep = run_one(RedirectUriCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED and scan.calls == []


@pytest.mark.parametrize("bad", [
    {"authorize_url": "https://a/authorize", "client_id": "c"},
    {"authorize_url": "", "client_id": "c", "redirect_uri": REGISTERED},
    {"authorize_url": "https://a/authorize", "client_id": 5, "redirect_uri": REGISTERED},
    "not a dict",
])
def test_redirect_incomplete_settings_are_skipped(bad):
    scan = scan_for(exact_match, oauth=None)
    scan.target["oauth"] = bad
    assert run_one(RedirectUriCheck(), scan).outcome == Outcome.SKIPPED


def test_redirect_scope_and_existing_query_are_kept():
    cfg = dict(CFG, authorize_url="https://auth.example.com/authorize?tenant=t1", scope="read")
    scan = scan_for(exact_match, oauth=cfg)
    run_one(RedirectUriCheck(), scan)
    q = parse_qs(urlsplit(scan.calls[0]["url"]).query)
    assert q["tenant"] == ["t1"] and q["scope"] == ["read"]
    assert q["response_type"] == ["code"] and q["client_id"] == ["test-client"]


# ---------------- scope abuse ----------------

TOKEN_URL = "https://api.example.com/oauth/token"


def make_provider(scope="read"):
    return OAuthClientCredentialsProvider(TOKEN_URL, "test-client", "test-secret-123", scope=scope)


def token_scan(handler):
    """Full path: ScanManager + gate + respx. Returns (scan, list of form dicts)."""
    forms = []
    target = make_target("https://api.example.com/", [])

    def reply(request):
        form = {k: v[0] for k, v in parse_qs(request.content.decode()).items()}
        forms.append(form)
        return handler(form)
    mock = new_mock()
    mock.route(host=PUBLIC_IP, method="POST").mock(side_effect=reply)
    scan = run_scan_with_respx(mock, [ScopeAbuseCheck()], target,
                               accounts={"oauth": make_provider()})
    return scan, forms


def grant(scope):
    return httpx.Response(200, json={"access_token": "tok-abc", "token_type": "Bearer",
                                     "expires_in": 300, "scope": scope})


def test_scope_server_grants_whatever_is_asked_is_found():
    scan, forms = token_scan(lambda form: grant(form.get("scope", "")))
    assert scan.results[0].outcome == Outcome.FINDING
    f = scan.findings[0]
    assert f.severity == Severity.HIGH and f.status == FindingStatus.SUSPECTED
    assert f.confidence == Confidence.MEDIUM
    assert "admin" in f.title
    assert f.evidence["baseline_scope"] == "read"
    assert len(forms) == 2 and forms[0]["scope"] == "read"
    assert forms[1]["scope"].startswith("read admin write")


def test_scope_server_that_ignores_extra_scope_passes():
    scan, forms = token_scan(lambda form: grant("read"))
    assert scan.results[0].outcome == Outcome.PASSED and not scan.findings


def test_scope_server_that_refuses_extra_scope_passes():
    def handler(form):
        if "admin" in form.get("scope", ""):
            return httpx.Response(400, json={"error": "invalid_scope"})
        return grant("read")
    scan, forms = token_scan(handler)
    assert scan.results[0].outcome == Outcome.PASSED
    assert "refused" in scan.results[0].message


def test_scope_server_that_hides_the_granted_scope_is_manual():
    scan, forms = token_scan(lambda form: grant(""))
    assert scan.results[0].outcome == Outcome.MANUAL


def test_scope_extra_scope_already_in_baseline_is_not_reported():
    # The client legitimately has "write": getting "write" back is not escalation
    scan, forms = token_scan(lambda form: grant("read write"))
    assert scan.results[0].outcome == Outcome.PASSED


def test_scope_evidence_has_no_token_or_secret():
    scan, forms = token_scan(lambda form: grant(form.get("scope", "")))
    dumped = repr(scan.findings[0].to_dict())
    assert "tok-abc" not in dumped and "test-secret-123" not in dumped


def test_scope_skipped_without_the_oauth_account():
    rep = run_checks(FakeScan(lambda *a: R(200)), [ScopeAbuseCheck()])[0]
    assert rep.outcome == Outcome.SKIPPED


def test_scope_skipped_when_the_account_is_another_kind():
    class Other:
        pass
    scan = FakeScan(lambda *a: R(200), accounts={"oauth": Other()})
    rep = run_one(ScopeAbuseCheck(), scan)
    assert rep.outcome == Outcome.SKIPPED


def test_scope_requests_stay_inside_the_gate_budget():
    scan, forms = token_scan(lambda form: grant("read"))
    assert len(forms) == 2


# ---------------- list ----------------

def test_oauth_checks_list():
    assert [c.id for c in OAUTH_CHECKS] == ["oauth_redirect_uri", "oauth_scope_abuse"]
    assert OAUTH_CHECKS[1].requires == ("oauth",)
    assert all(c.category == "OAuth" for c in OAUTH_CHECKS)


def test_unsupported_flows_are_written_down():
    import app.scanner.oauth_checks as m
    doc = m.__doc__
    for word in ("UNSUPPORTED", "implicit", "device code", "PKCE", "refresh token",
                 "introspection", "OpenID Connect"):
        assert word in doc


def test_redirect_200_page_that_says_error_is_not_an_acceptance():
    def handler(method, url, account, headers, body):
        if uri_of(url) == REGISTERED:
            return redirect(REGISTERED)
        return R(200, "<html>Invalid redirect address</html>")
    rep = run_one(RedirectUriCheck(), scan_for(handler))
    assert rep.outcome == Outcome.PASSED


def test_redirect_client_error_status_is_not_an_acceptance():
    def handler(method, url, account, headers, body):
        if uri_of(url) == REGISTERED:
            return redirect(REGISTERED)
        return R(404, "<html>gone</html>")
    rep = run_one(RedirectUriCheck(), scan_for(handler))
    assert rep.outcome == Outcome.PASSED


def test_scope_unrelated_extra_scope_is_not_an_escalation():
    # the plain request gets "read"; the escalated one gets "read email" (not in our list)
    scan, forms = token_scan(lambda form: grant("read email" if "admin" in form["scope"] else "read"))
    assert scan.results[0].outcome == Outcome.PASSED
