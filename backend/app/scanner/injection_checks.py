"""Check family I: Injection indicators.

Four checks. INDICATORS ONLY: harmless markers, never a payload that reads or
changes data, and every check stops at the first sign on an endpoint.

  inject_nosql       a NoSQL operator ({"$ne": null}) in a JSON field
  inject_command     shell arithmetic in a query parameter
  inject_traversal   ../ in a query parameter
  inject_ssti        template math in a query parameter

How a sign is recognised
  * command and template injection: the CALCULATED number (MATH_RESULT) shows up
    in the reply. A server that only repeats our text never shows it.
  * path traversal: a line of a standard test file shows up. The file content is
    NEVER kept: the evidence holds a placeholder instead.
  * NoSQL: a request refused with a wrong value succeeds with an operator, or
    the reply shows a MongoDB error that the normal request did not show.

Safety
  * command, traversal and template tests are GET requests (like check family C).
  * The NoSQL test needs a JSON body, so it runs ONLY on the lab and only for
    endpoints that list a "json" body.
  * Every request goes through scan.request() (the safety gate). A request the
    gate blocks is skipped; a used-up budget stops the check.
"""
import re
from urllib.parse import quote, urlsplit

from app.core.safety_gate import RequestBlocked
from app.scanner.input_checks import PUBLIC_HINTS, _acct, _text, _url_query
from app.scanner.mass_assignment import _fill_ids, _origin
from app.scanner.payloads import (
    CMD_PAYLOADS,
    DEFAULT_PARAMS,
    MATH_RESULT,
    NOSQL_PAYLOADS,
    NOSQL_WRONG_VALUE,
    SSTI_PAYLOADS,
    TRAVERSAL_PAYLOADS,
)
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.auth_providers import _lab_http_allowed
from app.services.scan_manager import BaseCheck, CheckReport

CATEGORY = "Input and injection"
MAX_TARGETS = 4          # endpoint + parameter pairs, keeps the scan inside the budget
WRITE_METHODS = ("POST", "PUT", "PATCH")
FILE_PLACEHOLDER = "[file content is not stored]"

TRAVERSAL_SIGNATURE = re.compile(
    r"(root:[x*!]?:0:0:|\[fonts\]|\[extensions\]|for 16-bit app support)",
    re.IGNORECASE)
NOSQL_ERROR = re.compile(
    r"(MongoServerError|MongoError|MongooseError|CastError|BSONError|"
    r"unknown (?:top level )?operator|(?:can't|cannot) use \$|\$where)",
    re.IGNORECASE)
AUTHISH = re.compile(r"pass|pwd|user|login|email|token|name", re.IGNORECASE)


def _stop_if_budget(error):
    """A used-up budget or a cancelled scan must stop the check, not be skipped."""
    text = str(error)
    if "budget" in text or "cancelled" in text:
        raise error


# ---------------------------------------------------------------------------
# GET based checks: command, path traversal, template
# ---------------------------------------------------------------------------

def _param_targets(scan):
    """[(path template, query parameter name)] for GET endpoints."""
    raw = scan.target.get("endpoints") or []
    out = []
    for ep in raw:
        if isinstance(ep, str):
            method, path, params = "GET", ep, []
        else:
            method = str(ep.get("method", "GET")).upper()
            path = str(ep.get("path", ""))
            params = ep.get("params") or []
        if method != "GET" or not path.startswith("/"):
            continue
        if any(h in path.lower() for h in PUBLIC_HINTS):
            continue
        names = [p for p in params if isinstance(p, str)][:2] or list(DEFAULT_PARAMS)
        for name in names:
            if (path, name) not in out:
                out.append((path, name))
    if not raw:
        out.append((urlsplit(scan.target["url"]).path or "/", DEFAULT_PARAMS[0]))
    return out[:MAX_TARGETS]


async def _baseline(scan, tpl, param, acct):
    """The normal answer for one endpoint and parameter. Shared by all checks."""
    cache = scan.__dict__.setdefault("_inj_base", {})
    key = (tpl, param)
    if key not in cache:
        cache[key] = await scan.request(
            "GET", _url_query(scan, tpl, param + "=1"), account=acct)
    return cache[key]


class _GetInjectionCheck(BaseCheck):
    category = CATEGORY
    payloads = ()          # [(label, value)]
    title = ""
    impact = ""
    fix = ""
    severity = Severity.HIGH

    def detect(self, resp, base_text):
        """Return a short description of the sign, or '' when there is none."""
        raise NotImplementedError

    def body_for_evidence(self, resp):
        return _text(resp)

    async def run(self, scan):
        targets = _param_targets(scan)
        if not targets:
            return CheckReport(Outcome.SKIPPED, "no GET endpoints to test")
        acct = _acct(scan)
        findings, tested, blocked = [], 0, 0
        for tpl, param in targets:
            base = await _baseline(scan, tpl, param, acct)
            if base.status_code in (401, 403, 404):
                continue
            tested += 1
            base_text = _text(base)
            for label, value in self.payloads:
                url = _url_query(scan, tpl, param + "=" + quote(value, safe=""))
                try:
                    resp = await scan.request("GET", url, account=acct)
                except RequestBlocked as e:
                    _stop_if_budget(e)
                    blocked += 1
                    continue
                seen = self.detect(resp, base_text)
                if seen:
                    findings.append(Finding(
                        title=self.title + " (" + seen + ", input: " + label + ")",
                        category=CATEGORY,
                        endpoint="GET " + tpl,
                        severity=self.severity,
                        confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        impact=self.impact,
                        fix=self.fix,
                        evidence=make_evidence("GET", url, {}, resp.status_code,
                                               self.body_for_evidence(resp)),
                    ))
                    break  # stop at the first sign
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " endpoint(s) need attention", findings)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested) + " endpoint(s) showed no sign"
                               + (" (%d request(s) blocked by the gate)" % blocked
                                  if blocked else ""))
        return CheckReport(
            Outcome.SKIPPED,
            "no endpoint answered the normal request (it may need a login: "
            "give the scan a user_a account)")


class CommandInjectionCheck(_GetInjectionCheck):
    id = "inject_command"
    name = "Inject 1: command injection indicators"
    payloads = CMD_PAYLOADS
    title = "Server runs shell commands from input"
    impact = ("The server calculated a shell expression that was sent as input, "
              "so input reaches a shell. This is a strong sign of command "
              "injection but not proof: confirm by hand.")
    fix = ("Never pass input to a shell. Use library functions or an argument "
           "list without a shell, and validate input against a strict allow-list.")

    def detect(self, resp, base_text):
        text = _text(resp)
        if MATH_RESULT in text and MATH_RESULT not in base_text:
            return "shell arithmetic was calculated"
        return ""


class SstiCheck(_GetInjectionCheck):
    id = "inject_ssti"
    name = "Inject 2: template injection indicators"
    payloads = SSTI_PAYLOADS
    title = "Server evaluates template code from input"
    impact = ("The server calculated a template expression that was sent as "
              "input, so input is treated as template code. This is a strong "
              "sign of server-side template injection but not proof: confirm by hand.")
    fix = ("Never build a template from user input. Pass input as data to a "
           "fixed template and turn on auto-escaping or a sandbox.")

    def detect(self, resp, base_text):
        text = _text(resp)
        if MATH_RESULT in text and MATH_RESULT not in base_text:
            return "template math was calculated"
        return ""


class PathTraversalCheck(_GetInjectionCheck):
    id = "inject_traversal"
    name = "Inject 3: path traversal indicators"
    payloads = TRAVERSAL_PAYLOADS
    title = "Path traversal reached a system file"
    impact = ("A parameter let the request leave its folder and read a standard "
              "system test file. The file content is not stored in this report. "
              "Confirm by hand.")
    fix = ("Do not build file paths from input. Map input to a fixed list of "
           "allowed files, or resolve the path and check that it stays inside "
           "the allowed folder.")

    def detect(self, resp, base_text):
        if TRAVERSAL_SIGNATURE.search(_text(resp)) and not TRAVERSAL_SIGNATURE.search(base_text):
            return "a system file line appeared"
        return ""

    def body_for_evidence(self, resp):
        return FILE_PLACEHOLDER


# ---------------------------------------------------------------------------
# NoSQL: JSON body, lab only
# ---------------------------------------------------------------------------

def _json_targets(scan):
    """[(method, path template, path, body, fields)] for JSON write endpoints."""
    out = []
    for ep in scan.target.get("endpoints") or []:
        if not isinstance(ep, dict):
            continue
        method = str(ep.get("method", "")).upper()
        path = str(ep.get("path", ""))
        body = ep.get("json")
        if method not in WRITE_METHODS or not path.startswith("/") or not isinstance(body, dict):
            continue
        fields = [k for k, v in body.items() if isinstance(v, str)]
        fields.sort(key=lambda k: not AUTHISH.search(k))
        filled = _fill_ids(path)
        if fields and filled is not None:
            out.append((method, path, filled, body, fields[:2]))
    return out[:2]


class NoSqlInjectionCheck(BaseCheck):
    id = "inject_nosql"
    name = "Inject 4: NoSQL operator indicators"
    category = CATEGORY

    async def run(self, scan):
        if not _lab_http_allowed(scan.target["url"]):
            return CheckReport(Outcome.SKIPPED, "JSON body tests run on the lab only")
        targets = _json_targets(scan)
        if not targets:
            return CheckReport(Outcome.SKIPPED,
                               "no POST, PUT or PATCH endpoint with a 'json' body")
        acct, origin = _acct(scan), _origin(scan)
        findings, tested = [], 0
        for method, tpl, path, body, fields in targets:
            url = origin + path
            for field in fields:
                wrong = await scan.request(method, url, account=acct,
                                           json_body={**body, field: NOSQL_WRONG_VALUE})
                if wrong.status_code in (404, 405):
                    continue  # endpoint does not exist or takes no such method
                tested += 1
                base_text = _text(wrong)
                accepts_anything = 200 <= wrong.status_code < 300
                for label, operator in NOSQL_PAYLOADS:
                    resp = await scan.request(method, url, account=acct,
                                              json_body={**body, field: operator})
                    code = resp.status_code
                    text = _text(resp)
                    if 200 <= code < 300 and not accepts_anything:
                        findings.append(self._finding(
                            method, tpl, url, resp, field, label, bypass=True))
                        break
                    if NOSQL_ERROR.search(text) and not NOSQL_ERROR.search(base_text):
                        findings.append(self._finding(
                            method, tpl, url, resp, field, label, bypass=False))
                        break
                    if accepts_anything:
                        break  # cannot judge by status: one try for an error sign
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " field(s) accepted a query operator", findings)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested)
                               + " field(s) refused or ignored the query operator")
        return CheckReport(Outcome.SKIPPED, "no endpoint answered the test request")

    @staticmethod
    def _finding(method, tpl, url, resp, field, label, bypass):
        evidence = make_evidence(method, url, {}, resp.status_code, _text(resp))
        evidence["field"] = field[:40]
        evidence["operator"] = label
        if bypass:
            title = ("NoSQL operator accepted in field '" + field[:40]
                     + "' (success where a wrong value was refused)")
            severity = Severity.HIGH
            impact = ("The server answered success to a query operator where it "
                      "refused a wrong value. This is a strong sign of NoSQL "
                      "injection (for example a login bypass) but not proof: "
                      "confirm by hand.")
        else:
            title = ("NoSQL operator reaches the database in field '" + field[:40]
                     + "' (database error)")
            severity = Severity.MEDIUM
            impact = ("The operator caused a database error that the normal "
                      "request did not cause, so input reaches the query. "
                      "Confirm by hand.")
        return Finding(
            title=title, category=CATEGORY, endpoint=method + " " + tpl,
            severity=severity, confidence=Confidence.MEDIUM,
            status=FindingStatus.SUSPECTED, impact=impact,
            fix=("Check that every field is a plain string or number, reject "
                 "objects and keys that start with $, and build queries with a "
                 "schema validator or a sanitizing library."),
            evidence=evidence)


INJECTION_CHECKS = [CommandInjectionCheck(), SstiCheck(), PathTraversalCheck(),
                    NoSqlInjectionCheck()]
INJECTION_CHECK_IDS = [c.id for c in INJECTION_CHECKS]
