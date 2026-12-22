"""Check family E (continued): more security configuration checks.

Three checks next to the five in config_checks.py:

  config_cookies   cookie flags (Secure, HttpOnly, SameSite) on the cookies the
                   tested endpoints set. Only cookie NAMES are kept, never values.
  config_methods   asks OPTIONS and reads the Allow header for risky methods
                   (TRACE, CONNECT). The safety gate never sends TRACE or CONNECT
                   itself, so this check only reads what the server advertises.
  config_debug     looks for well-known debug, admin and docs paths. A path only
                   counts when the reply matches its signature, so a site that
                   answers 200 for everything is not reported.

Safety: GET and OPTIONS only, every request through scan.request() (the safety
gate). The debug probes send NO login on purpose, and at most DEBUG_MAX paths.
"""
import re
from urllib.parse import urlsplit

from app.core.safety_gate import RequestBlocked
from app.scanner.config_checks import (
    CATEGORY,
    _acct,
    _endpoints,
    _finding,
    _get_probe,
    _headers,
    _origin,
    _text,
)
from app.scanner.injection_checks import _stop_if_budget
from app.scanner.payloads import DEBUG_PATHS, RISKY_METHODS, SESSION_COOKIE_HINT
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from app.services.scan_manager import BaseCheck, CheckReport

# Several Set-Cookie headers arrive joined with ", ". A comma followed by
# "name=" starts a new cookie; the comma in "Expires=Wed, 21 Oct ..." does not.
COOKIE_SPLIT = re.compile(r",\s*(?=[^;,=\s]+=)")
SESSION_LIKE = re.compile(SESSION_COOKIE_HINT, re.IGNORECASE)
DEBUG_MAX = 14
MAX_OPTIONS = 3
SEVERITY = {"low": Severity.LOW, "medium": Severity.MEDIUM, "high": Severity.HIGH}


def parse_cookies(resp):
    """[(name, set of lower-case attributes, samesite value or None)]. No values."""
    raw = _headers(resp).get("set-cookie", "")
    out = []
    for part in COOKIE_SPLIT.split(raw) if raw else []:
        pieces = [p.strip() for p in part.split(";")]
        name = pieces[0].split("=", 1)[0].strip()
        if not name:
            continue
        attrs = {p.split("=", 1)[0].strip().lower() for p in pieces[1:]}
        samesite = next((p.split("=", 1)[1].strip().lower() for p in pieces[1:]
                         if p.lower().startswith("samesite=") and "=" in p), None)
        out.append((name, attrs, samesite))
    return out


def _missing_flags(attrs, samesite, https):
    missing = []
    if https and "secure" not in attrs:
        missing.append("Secure")
    if "httponly" not in attrs:
        missing.append("HttpOnly")
    if samesite is None:
        missing.append("SameSite")
    elif samesite == "none" and "secure" not in attrs:
        missing.append("Secure (needed with SameSite=None)")
    return missing


class CookieFlagsCheck(BaseCheck):
    id = "config_cookies"
    name = "Config 6: cookie flags"
    category = CATEGORY

    async def run(self, scan):
        probe = await _get_probe(scan)
        if not probe:
            return CheckReport(Outcome.SKIPPED, "no endpoint to test")
        https = urlsplit(scan.target["url"]).scheme == "https"
        seen = {}
        for tpl, url, resp in probe:
            for name, attrs, samesite in parse_cookies(resp):
                if name not in seen:
                    seen[name] = (_missing_flags(attrs, samesite, https), tpl, url, resp)
        if not seen:
            return CheckReport(Outcome.SKIPPED,
                               "no cookie was set by the endpoints tested (a login "
                               "request may set one: it is not sent by this check)")
        bad = {n: v for n, v in seen.items() if v[0]}
        if not bad:
            return CheckReport(Outcome.PASSED, str(len(seen)) + " cookie(s) have the expected flags")
        session_bad = [n for n, v in bad.items() if SESSION_LIKE.search(n)
                       and any(f.startswith(("Secure", "HttpOnly")) for f in v[0])]
        first = next(iter(bad.values()))
        finding = _finding(
            "Cookie flags missing on " + ", ".join(sorted(bad)[:5]),
            first[1], first[2], first[3],
            Severity.MEDIUM if session_bad else Severity.LOW,
            Confidence.MEDIUM, FindingStatus.SUSPECTED,
            "Cookies without Secure, HttpOnly or SameSite are easier to steal or "
            "to misuse from another site. A flag that is not needed for a pure "
            "token API may be fine: review each cookie."
            + ("" if https else " Secure is not checked because the target uses plain http."),
            "Set Secure, HttpOnly and SameSite=Lax (or Strict) on every cookie, "
            "and always on session cookies.", body="")
        finding.evidence["cookies"] = [
            {"name": n[:40], "missing": v[0]} for n, v in sorted(bad.items())[:10]]
        return CheckReport(Outcome.FINDING, str(len(bad)) + " of " + str(len(seen))
                           + " cookie(s) miss a flag", [finding])


class RiskyMethodsCheck(BaseCheck):
    id = "config_methods"
    name = "Config 7: risky HTTP methods offered"
    category = CATEGORY

    async def run(self, scan):
        acct = _acct(scan)
        findings, with_allow = [], 0
        for tpl, url in _endpoints(scan)[:MAX_OPTIONS]:
            resp = await scan.request("OPTIONS", url, account=acct)
            allow = _headers(resp).get("allow", "")
            if not allow:
                continue
            with_allow += 1
            offered = {m.strip().upper() for m in allow.split(",")}
            risky = sorted(offered & set(RISKY_METHODS))
            if risky:
                findings.append(_finding(
                    "Risky HTTP method offered: " + ", ".join(risky), tpl, url, resp,
                    Severity.LOW, Confidence.MEDIUM, FindingStatus.SUSPECTED,
                    "The server says it accepts " + ", ".join(risky) + ". TRACE can "
                    "help steal cookies and headers in some setups. The scanner does "
                    "not send these methods itself: this is what the server advertises.",
                    "Turn off TRACE and CONNECT on the server or proxy.",
                    body=""))
                break
        if findings:
            return CheckReport(Outcome.FINDING, "the server offers a risky method", findings)
        if with_allow:
            return CheckReport(Outcome.PASSED, str(with_allow) + " endpoint(s) offered no risky method")
        return CheckReport(Outcome.SKIPPED, "no Allow header was seen in the OPTIONS replies")


class DebugEndpointsCheck(BaseCheck):
    id = "config_debug"
    name = "Config 8: debug and docs endpoints are not public"
    category = CATEGORY

    async def run(self, scan):
        origin = _origin(scan)
        hits, tried, blocked = [], 0, 0
        for path, label, signature, severity, group in DEBUG_PATHS[:DEBUG_MAX]:
            try:
                resp = await scan.request("GET", origin + path)   # no login on purpose
            except RequestBlocked as e:
                _stop_if_budget(e)
                blocked += 1
                continue
            tried += 1
            if 200 <= resp.status_code < 300 and re.search(signature, _text(resp)):
                hits.append((path, label, severity, group, resp))
        if not tried:
            return CheckReport(Outcome.SKIPPED, "every path was outside the approved scope "
                               "(the scan scope is a sub-path, not the site root)")
        findings = []
        docs = [h for h in hits if h[3] == "docs"]
        if docs:
            findings.append(_finding(
                "API documentation is public (" + ", ".join(h[0] for h in docs) + ")",
                docs[0][0], origin + docs[0][0], docs[0][4], Severity.LOW,
                Confidence.MEDIUM, FindingStatus.SUSPECTED,
                "Public API documentation lists every endpoint and field. This is "
                "fine for a public API, but in production it helps attackers.",
                "Turn the docs off in production or put them behind a login."))
        for path, label, severity, group, resp in [h for h in hits if h[3] != "docs"][:5]:
            sure = severity == "high"
            findings.append(_finding(
                label + " is reachable without login (" + path + ")",
                path, origin + path, resp, SEVERITY[severity],
                Confidence.HIGH if sure else Confidence.MEDIUM,
                FindingStatus.CONFIRMED if sure else FindingStatus.SUSPECTED,
                "A debug or management page is open to anyone. It can show "
                "settings, secrets or internal details. Values are masked here.",
                "Turn the page off in production, or restrict it to an internal "
                "network and require a login."))
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings)) + " exposed path group(s) found", findings)
        return CheckReport(Outcome.PASSED, str(tried) + " well-known path(s) checked: none exposed"
                           + (" (%d outside the scope)" % blocked if blocked else ""))


HARDENING_CHECKS = [CookieFlagsCheck(), RiskyMethodsCheck(), DebugEndpointsCheck()]
HARDENING_CHECK_IDS = [c.id for c in HARDENING_CHECKS]
