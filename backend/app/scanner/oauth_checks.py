"""Check family K: OAuth 2.0.

Two checks, each for one flow:

  oauth_redirect_uri  AUTHORIZATION CODE flow: does the authorization endpoint
                      check the redirect_uri? It asks with look-alike addresses
                      and reads the answer. Nothing is followed or sent to the
                      look-alike address (it is a reserved .example name).
  oauth_scope_abuse   CLIENT CREDENTIALS flow: does the token endpoint grant
                      more scope than the test client was given?

Settings
  redirect check: scan.target["oauth"] = {
        "authorize_url": "...", "client_id": "...",
        "redirect_uri": "<the registered address>", "scope": "optional"}
  scope check:    a test account called "oauth" (OAuthClientCredentialsProvider).

SUPPORTED:    client credentials (token and scope abuse), authorization code
              (redirect_uri validation only, on the authorization endpoint).
UNSUPPORTED:  implicit flow, resource owner password flow, device code flow,
              PKCE downgrade tests, refresh token rotation and reuse, token
              introspection and revocation, dynamic client registration,
              OpenID Connect ID token checks, private_key_jwt or mTLS client
              login, the login and consent pages (no browser automation), and
              state / CSRF handling on the callback.

Safety: every request goes through scan.request() or the provider's prepare(),
both through the safety gate. The test client should have the least privilege.
Tokens are never printed or stored.
"""
import json
from urllib.parse import urlencode, urlsplit

from app.scanner.payloads import OAUTH_EVIL_HOST, OAUTH_SCOPE_ESCALATION
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.auth_providers import AuthError
from app.services.auth_token_providers import OAuthClientCredentialsProvider
from app.services.scan_manager import BaseCheck, CheckReport

CATEGORY = "OAuth"


def _text(resp):
    try:
        return resp.text or ""
    except Exception:
        return ""


def _location(resp):
    try:
        return {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}.get("location", "")
    except Exception:
        return ""


def _config(scan):
    cfg = scan.target.get("oauth")
    if not isinstance(cfg, dict):
        return None
    if not all(isinstance(cfg.get(k), str) and cfg[k] for k in
               ("authorize_url", "client_id", "redirect_uri")):
        return None
    return cfg


def _variants(registered):
    parts = urlsplit(registered)
    host, path = parts.hostname or "", parts.path or "/"
    scheme = parts.scheme or "https"
    evil = OAUTH_EVIL_HOST
    return [
        ("other domain", "https://%s/callback" % evil),
        ("registered host as prefix", "%s://%s.%s%s" % (scheme, host, evil, path)),
        ("user info trick", "%s://%s@%s%s" % (scheme, host, evil, path)),
        ("path change", registered.split("?")[0].rstrip("/") + "/../api-gapwolf-test"),
    ]


def _authorize_url(cfg, redirect_uri):
    query = {"response_type": "code", "client_id": cfg["client_id"],
             "redirect_uri": redirect_uri, "state": "api-gapwolf-state"}
    if cfg.get("scope"):
        query["scope"] = cfg["scope"]
    sep = "&" if "?" in cfg["authorize_url"] else "?"
    return cfg["authorize_url"] + sep + urlencode(query)


def _honored(resp):
    """The server redirects to the attacker address."""
    host = urlsplit(_location(resp)).hostname or ""
    return host == OAUTH_EVIL_HOST or host.endswith("." + OAUTH_EVIL_HOST)


def _accepted(resp):
    """2xx or 3xx and no sign of an error."""
    if not 200 <= resp.status_code < 400:
        return False
    shown = (_location(resp) + " " + _text(resp)[:2000]).lower()
    return "error" not in shown and "invalid" not in shown


class RedirectUriCheck(BaseCheck):
    id = "oauth_redirect_uri"
    name = "OAuth 1: redirect_uri is validated"
    category = CATEGORY

    async def run(self, scan):
        cfg = _config(scan)
        if cfg is None:
            return CheckReport(Outcome.SKIPPED, "no OAuth authorization settings "
                               "(target['oauth'] needs authorize_url, client_id, redirect_uri)")
        base = await scan.request("GET", _authorize_url(cfg, cfg["redirect_uri"]))
        if not _accepted(base):
            return CheckReport(Outcome.MANUAL,
                               "the registered redirect_uri was not accepted (status "
                               + str(base.status_code) + "): check client_id and redirect_uri")
        accepted = []
        for label, evil_uri in _variants(cfg["redirect_uri"]):
            url = _authorize_url(cfg, evil_uri)
            resp = await scan.request("GET", url)
            if _honored(resp):
                return self._report(url, resp, label, honored=True)
            if _accepted(resp):
                accepted.append((label, url, resp))
        if not accepted:
            return CheckReport(Outcome.PASSED, "look-alike redirect_uri values were refused")
        # Some servers answer every request the same way (for example a login
        # page). Compare with a plainly invalid value before calling it a finding.
        control = await scan.request("GET", _authorize_url(cfg, "not-a-uri"))
        if _accepted(control):
            return CheckReport(Outcome.MANUAL, "the server answers the same for any redirect_uri: "
                               "check by hand that it is validated")
        label, url, resp = accepted[0]
        return self._report(url, resp, label, honored=False)

    @staticmethod
    def _report(url, resp, label, honored):
        evidence = make_evidence("GET", url, {}, resp.status_code, _text(resp))
        evidence["variant"] = label
        if honored:
            title = "OAuth redirect_uri is not validated (redirect to attacker address: " + label + ")"
            severity, conf, status = Severity.HIGH, Confidence.HIGH, FindingStatus.CONFIRMED
            impact = ("The authorization server redirects to an address it was "
                      "never given. An attacker can steal authorization codes.")
        else:
            title = "OAuth redirect_uri may not be validated (look-alike accepted: " + label + ")"
            severity, conf, status = Severity.MEDIUM, Confidence.MEDIUM, FindingStatus.SUSPECTED
            impact = ("The server accepted a look-alike redirect_uri without an "
                      "error while it refuses a plainly invalid one. Confirm by hand.")
        finding = Finding(
            title=title, category=CATEGORY, endpoint="GET " + (urlsplit(url).path or "/"),
            severity=severity, confidence=conf, status=status, impact=impact,
            fix=("Compare the redirect_uri with the registered value by EXACT string "
                 "match. No prefix, wildcard or pattern matching."),
            evidence=evidence)
        return CheckReport(Outcome.FINDING, "redirect_uri check: " + label, [finding])


class ScopeAbuseCheck(BaseCheck):
    id = "oauth_scope_abuse"
    name = "OAuth 2: token scope cannot be escalated"
    category = CATEGORY
    requires = ("oauth",)

    async def run(self, scan):
        provider = scan.accounts.get("oauth")
        try:
            token_url, cid, secret = provider._token_url, provider._client_id, provider._client_secret
            asked = provider._scope
        except AttributeError:
            return CheckReport(Outcome.SKIPPED, "the 'oauth' account is not a client credentials account")
        await provider.prepare(scan.ctx, scan.resolver)            # normal token
        baseline = set(provider.granted_scope.split())
        extra_scopes = " ".join(OAUTH_SCOPE_ESCALATION)
        escalated = OAuthClientCredentialsProvider(
            token_url, cid, secret, scope=(asked + " " + extra_scopes).strip())
        try:
            await escalated.prepare(scan.ctx, scan.resolver)
        except AuthError as e:
            return CheckReport(Outcome.PASSED, "the server refused the escalated scope: " + str(e))
        granted_text = escalated.granted_scope
        extra = (set(granted_text.split()) & set(OAUTH_SCOPE_ESCALATION)) - baseline
        if extra:
            evidence = make_evidence("POST", token_url, {}, 200,
                                     json.dumps({"scope": granted_text[:200]}))
            evidence.update({"requested_scope": (asked + " " + extra_scopes).strip()[:200],
                             "baseline_scope": " ".join(sorted(baseline))[:200],
                             "granted_scope": granted_text[:200]})
            return CheckReport(Outcome.FINDING, "the token endpoint granted extra scope", [Finding(
                title="Token endpoint grants scopes the client was not given (" + ", ".join(sorted(extra)) + ")",
                category=CATEGORY, endpoint="POST " + (urlsplit(token_url).path or "/"),
                severity=Severity.HIGH, confidence=Confidence.MEDIUM,
                status=FindingStatus.SUSPECTED,
                impact=("A client can ask for more power than it was registered for "
                        "and get it. Confirm by hand that the token really works with "
                        "the extra scope."),
                fix=("Grant only the scopes registered for the client, ignore or "
                     "reject any others, and answer invalid_scope for requests above the limit."),
                evidence=evidence)])
        if not granted_text:
            return CheckReport(Outcome.MANUAL, "the server did not say which scope it granted: "
                               "compare the token's power by hand")
        return CheckReport(Outcome.PASSED, "no extra scope was granted")


OAUTH_CHECKS = [RedirectUriCheck(), ScopeAbuseCheck()]
OAUTH_CHECK_IDS = [c.id for c in OAUTH_CHECKS]
