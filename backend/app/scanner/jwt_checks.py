"""Check family G: JWT.

Four checks. The token of the test account user_a is decoded LOCALLY (no secret
guessing, no cracking). Test tokens that a correct server must refuse are sent
to endpoints that really need a login:

  jwt_alg_none          alg=none, no signature
  jwt_tampered_payload  changed payload, original signature kept
  jwt_stripped_signature  signature removed
  jwt_no_expiry         the token has no exp claim (local check, no request)

Every request goes through scan.request(), so the safety gate approves it.
The no-login baseline is shared with the authentication checks (same cache),
so running both costs no extra requests. At most MAX_PROTECTED endpoints are
tested and each forged token is sent once per endpoint.
"""
from urllib.parse import urlsplit

from app.scanner import jwt_tools
from app.scanner.auth_checks import endpoint_urls, is_open, is_rejected
from app.scanner.payloads import JWT_ALG_NONE_VARIANTS, JWT_TAMPER_CLAIM
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.scan_manager import BaseCheck, CheckReport

MAX_PROTECTED = 2
NOT_JWT = "the user_a token is not a JWT (three dot-separated parts)"
NO_PROTECTED = ("no protected endpoint found: none answered 401 or 403 with no "
                "login and 2xx with the user_a token")


def _path(url):
    return urlsplit(url).path or "/"


def _text(resp):
    try:
        return resp.text or ""
    except Exception:
        return ""


def _token_of(scan):
    getter = getattr(scan.accounts.get("user_a"), "_current_token", None)
    if getter is None:
        return None
    try:
        return getter()
    except Exception:
        return None


async def _get_probe(scan):
    """Find protected endpoints once per scan. The token is read AFTER the first
    request so an OAuth provider has fetched it."""
    probe = scan.__dict__.get("_jwt_probe")
    if probe is None:
        cache = scan.__dict__.setdefault("_auth_baseline", {})  # shared with Auth checks
        protected = []
        for url in endpoint_urls(scan):
            if url not in cache:
                cache[url] = await scan.request("GET", url)
            if not is_rejected(cache[url].status_code):
                continue
            valid = await scan.request("GET", url, account="user_a")
            if is_open(valid.status_code):
                protected.append((url, valid))
                if len(protected) >= MAX_PROTECTED:
                    break
        probe = {"token": _token_of(scan), "protected": protected}
        scan.__dict__["_jwt_probe"] = probe
    return probe


class _JwtCheck(BaseCheck):
    category = "Authentication"
    requires = ("user_a",)


class _ForgedTokenCheck(_JwtCheck):
    title = ""
    impact = ""
    fix = ""
    severity = Severity.CRITICAL

    def forged_tokens(self, token):
        raise NotImplementedError

    async def run(self, scan):
        probe = await _get_probe(scan)
        token = probe["token"]
        if not token or jwt_tools.split_jwt(token) is None:
            return CheckReport(Outcome.SKIPPED, NOT_JWT)
        if not probe["protected"]:
            return CheckReport(Outcome.SKIPPED, NO_PROTECTED)
        forged = [t for t in self.forged_tokens(token) if t]
        if not forged:
            return CheckReport(Outcome.SKIPPED,
                               "this token has no signature to test")
        findings = []
        for url, _valid in probe["protected"]:
            for test_token in forged:
                headers = {"Authorization": "Bearer " + test_token}
                resp = await scan.request("GET", url, headers=headers)
                if is_open(resp.status_code):
                    findings.append(Finding(
                        title=self.title,
                        category=self.category,
                        endpoint="GET " + _path(url),
                        severity=self.severity,
                        confidence=Confidence.HIGH,
                        status=FindingStatus.CONFIRMED,
                        impact=self.impact,
                        fix=self.fix,
                        evidence=make_evidence("GET", url, headers,
                                               resp.status_code, _text(resp)),
                    ))
                    break  # one finding per endpoint is enough
        if findings:
            return CheckReport(Outcome.FINDING, "the server accepted a forged token",
                               findings)
        return CheckReport(Outcome.PASSED, str(len(probe["protected"]))
                           + " protected endpoint(s) refused it")


class JwtAlgNoneCheck(_ForgedTokenCheck):
    id = "jwt_alg_none"
    name = "JWT 1: unsigned token (alg=none) accepted"
    title = "JWT with alg=none is accepted"
    impact = ("The server accepts a token that says it needs no signature, so "
              "anyone can create a token for any user without knowing a secret.")
    fix = ("Pin the allowed algorithm on the server (for example HS256 or "
           "RS256) and reject alg=none and any other algorithm. Never read the "
           "algorithm from the token header.")

    def forged_tokens(self, token):
        return [jwt_tools.forge_alg_none(token, v) for v in JWT_ALG_NONE_VARIANTS]


class JwtTamperedPayloadCheck(_ForgedTokenCheck):
    id = "jwt_tampered_payload"
    name = "JWT 2: changed payload accepted"
    title = "JWT signature is not verified (changed payload accepted)"
    impact = ("The server accepts a token whose payload was changed after it "
              "was signed, so anyone can edit their own claims, for example "
              "their user ID or role.")
    fix = ("Verify the signature of every token with a library, and check it "
           "BEFORE reading any claim. Answer 401 when verification fails.")

    def forged_tokens(self, token):
        return [jwt_tools.forge_tampered_payload(token, *JWT_TAMPER_CLAIM)]


class JwtStrippedSignatureCheck(_ForgedTokenCheck):
    id = "jwt_stripped_signature"
    name = "JWT 3: token without signature accepted"
    title = "JWT without a signature is accepted"
    impact = ("The server accepts a token with the signature removed, so the "
              "signature is not enforced and tokens can be forged.")
    fix = ("Require a valid signature on every token and answer 401 when it "
           "is empty or missing.")

    def forged_tokens(self, token):
        return [jwt_tools.forge_stripped_signature(token)]


class JwtNoExpiryCheck(_JwtCheck):
    id = "jwt_no_expiry"
    name = "JWT 4: token has no expiry (exp)"

    async def run(self, scan):
        probe = await _get_probe(scan)
        parsed = jwt_tools.split_jwt(probe["token"]) if probe["token"] else None
        if parsed is None:
            return CheckReport(Outcome.SKIPPED, NOT_JWT)
        header, payload, _ = parsed
        if jwt_tools.has_expiry(payload):
            return CheckReport(Outcome.PASSED, "the token carries an exp claim")
        status = probe["protected"][0][1].status_code if probe["protected"] else 0
        url = probe["protected"][0][0] if probe["protected"] else scan.target["url"]
        evidence = make_evidence("GET", url, {}, status, "")
        evidence["alg"] = str(header.get("alg", ""))[:20]
        evidence["claims"] = sorted(str(k)[:40] for k in payload)[:30]  # names only
        finding = Finding(
            title="JWT has no expiry (exp claim missing)",
            category=self.category,
            endpoint="GET " + _path(url),
            severity=Severity.MEDIUM,
            confidence=Confidence.HIGH,
            status=FindingStatus.CONFIRMED,
            impact=("A token that never expires stays valid forever if it is "
                    "stolen or leaked, and cannot be limited in time."),
            fix=("Add an exp claim with a short lifetime (minutes to hours) "
                 "and refresh tokens when needed. Reject tokens without exp."),
            evidence=evidence,
        )
        return CheckReport(Outcome.FINDING, "decoded locally: no exp claim", [finding])


JWT_CHECKS = [JwtAlgNoneCheck(), JwtTamperedPayloadCheck(),
              JwtStrippedSignatureCheck(), JwtNoExpiryCheck()]
JWT_CHECK_IDS = [c.id for c in JWT_CHECKS]
