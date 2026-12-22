"""Check family J: Resource consumption (OWASP API4).

Two checks:

  resource_pagination  asks a list endpoint for a huge page (limit=100000). If
                       the server hands back far more than a normal page, or so
                       much that the 1 MB response cap cut it, the page size is
                       not capped.
  resource_body_size   sends one very large and one deeply nested JSON body and
                       looks for a server that accepts the large body or fails
                       on the nested one.

Safety
  * The pagination test is a GET and runs everywhere. Replies stay inside the
    1 MB response cap of the safety gate (it cuts the download, then stops).
  * The body tests are writes, so they run ONLY on the lab. They send a fixed
    junk string, never real data. About 1 MB is sent per endpoint, once.
  * Every request goes through scan.request() (the safety gate), at most
    MAX_ENDPOINTS endpoints, at most 3 requests per endpoint.
"""
from urllib.parse import urlsplit

from app.core.safety_gate import RequestBlocked
from app.scanner.injection_checks import _stop_if_budget
from app.scanner.input_checks import PUBLIC_HINTS, _acct, _origin, _text, _url_query
from app.scanner.mass_assignment import _fill_ids, _json
from app.scanner.payloads import (
    HUGE_BODY_BYTES,
    NESTED_DEPTH,
    PAGINATION_HUGE,
    PAGINATION_OK_ITEMS,
    PAGINATION_PARAMS,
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

CATEGORY = "Resource consumption"
MAX_ENDPOINTS = 3
WRITE_METHODS = ("POST", "PUT", "PATCH")
JSON_HEADERS = {"Content-Type": "application/json"}


def _count_items(data):
    """Number of items in a list reply (a bare list, or the longest list inside)."""
    if isinstance(data, list):
        return len(data)
    if isinstance(data, dict):
        return max([len(v) for v in data.values() if isinstance(v, list)] or [0])
    return 0


def _list_targets(scan):
    """[(path, page size parameter)] for GET endpoints without an {id}."""
    raw = scan.target.get("endpoints") or []
    out = []
    for ep in raw:
        if isinstance(ep, str):
            method, path, params = "GET", ep, []
        else:
            method = str(ep.get("method", "GET")).upper()
            path = str(ep.get("path", ""))
            params = ep.get("params") or []
        if method != "GET" or not path.startswith("/") or "{" in path:
            continue
        if any(h in path.lower() for h in PUBLIC_HINTS):
            continue
        named = [p for p in params if p in PAGINATION_PARAMS]
        pair = (path, named[0] if named else PAGINATION_PARAMS[0])
        if pair not in out:
            out.append(pair)
    if not raw:
        out.append((urlsplit(scan.target["url"]).path or "/", PAGINATION_PARAMS[0]))
    return out[:MAX_ENDPOINTS]


class PaginationAbuseCheck(BaseCheck):
    id = "resource_pagination"
    name = "Resource 1: page size is capped"
    category = CATEGORY

    async def run(self, scan):
        targets = _list_targets(scan)
        if not targets:
            return CheckReport(Outcome.SKIPPED, "no list endpoint (GET without an {id}) to test")
        acct, origin = _acct(scan), _origin(scan)
        cache = scan.__dict__.setdefault("_res_base", {})
        findings, tested = [], 0
        for path, param in targets:
            if path not in cache:
                cache[path] = await scan.request("GET", origin + path, account=acct)
            base = cache[path]
            if base.status_code in (401, 403, 404):
                continue
            tested += 1
            url = _url_query(scan, path, param + "=" + str(PAGINATION_HUGE))
            try:
                resp = await scan.request("GET", url, account=acct)
            except RequestBlocked as e:
                _stop_if_budget(e)
                continue
            code = resp.status_code
            if 200 <= code < 300:
                normal, huge = _count_items(_json(base)), _count_items(_json(resp))
                truncated = bool(getattr(resp, "truncated", False))
                if truncated or (huge > PAGINATION_OK_ITEMS and huge > normal):
                    findings.append(self._finding(path, param, url, resp, normal, huge, truncated))
            elif code >= 500 and base.status_code < 500:
                findings.append(Finding(
                    title="Server error on a huge page size (" + param + "=" + str(PAGINATION_HUGE) + ")",
                    category=CATEGORY, endpoint="GET " + path, severity=Severity.LOW,
                    confidence=Confidence.LOW, status=FindingStatus.MANUAL,
                    impact=("The server failed instead of refusing a huge page size. "
                            "An odd response alone is not proof: review it by hand."),
                    fix="Set a maximum page size and answer 400 for larger values.",
                    evidence=make_evidence("GET", url, {}, code, _text(resp))))
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " endpoint(s) need attention", findings)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested)
                               + " list endpoint(s) capped or refused the huge page size")
        return CheckReport(Outcome.SKIPPED, "no list endpoint answered the normal request "
                           "(it may need a login: give the scan a user_a account)")

    @staticmethod
    def _finding(path, param, url, resp, normal, huge, truncated):
        shown = "more than the 1 MB response cap" if truncated else str(huge) + " items"
        evidence = make_evidence("GET", url, {}, resp.status_code, _text(resp))
        evidence.update({"parameter": param, "items_normal": normal,
                         "items_huge": huge, "cut_by_response_cap": truncated})
        return Finding(
            title="Page size is not capped (" + param + "=" + str(PAGINATION_HUGE)
                  + " returned " + shown + ")",
            category=CATEGORY, endpoint="GET " + path, severity=Severity.MEDIUM,
            confidence=Confidence.MEDIUM, status=FindingStatus.SUSPECTED,
            impact=("A caller can ask for the whole table in one request. This "
                    "makes data scraping easy and can overload the server."),
            fix=("Set a maximum page size on the server (for example 100), ignore "
                 "or reject larger values, and use cursor or page based paging."),
            evidence=evidence)


class BodySizeCheck(BaseCheck):
    id = "resource_body_size"
    name = "Resource 2: huge and deeply nested bodies"
    category = CATEGORY

    async def run(self, scan):
        if not _lab_http_allowed(scan.target["url"]):
            return CheckReport(Outcome.SKIPPED, "body size tests run on the lab only")
        targets = []
        for ep in scan.target.get("endpoints") or []:
            if not isinstance(ep, dict):
                continue
            method, path = str(ep.get("method", "")).upper(), str(ep.get("path", ""))
            filled = _fill_ids(path) if path.startswith("/") else None
            if method in WRITE_METHODS and filled is not None and (method, path) not in [
                    (t[0], t[1]) for t in targets]:
                targets.append((method, path, filled))
        targets = targets[:2]
        if not targets:
            return CheckReport(Outcome.SKIPPED, "no POST, PUT or PATCH endpoint in the spec")
        acct, origin = _acct(scan), _origin(scan)
        huge = ('{"api_gapwolf_test": "' + "A" * HUGE_BODY_BYTES + '"}').encode()
        nested = ("[" * NESTED_DEPTH + "]" * NESTED_DEPTH).encode()
        findings, tested = [], 0
        for method, tpl, path in targets:
            url = origin + path
            big = await scan.request(method, url, account=acct, headers=dict(JSON_HEADERS), content=huge)
            if big.status_code in (404, 405):
                continue
            tested += 1
            if 200 <= big.status_code < 300:
                findings.append(self._finding(
                    method, tpl, url, big, Severity.LOW, Confidence.LOW, FindingStatus.SUSPECTED,
                    "Large request body accepted (about %d KB)" % (HUGE_BODY_BYTES // 1024),
                    "The server accepted a very large body without a size limit. "
                    "Attackers can use big requests to use up memory or storage. "
                    "If large uploads are intended on this endpoint this is fine."))
            elif big.status_code >= 500:
                findings.append(self._finding(
                    method, tpl, url, big, Severity.LOW, Confidence.LOW, FindingStatus.MANUAL,
                    "Server error on a large request body",
                    "The server failed instead of refusing a large body with 413. "
                    "An odd response alone is not proof: review it by hand."))
            deep = await scan.request(method, url, account=acct, headers=dict(JSON_HEADERS), content=nested)
            if deep.status_code >= 500:
                findings.append(self._finding(
                    method, tpl, url, deep, Severity.LOW, Confidence.LOW, FindingStatus.MANUAL,
                    "Server error on deeply nested JSON (%d levels)" % NESTED_DEPTH,
                    "The JSON parser failed on deep nesting. Parsers that do not limit "
                    "depth can be crashed or slowed down. Review it by hand."))
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " body size issue(s) to review", findings)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested)
                               + " endpoint(s) refused the large body and handled the nested one")
        return CheckReport(Outcome.SKIPPED, "no write endpoint answered the test request")

    @staticmethod
    def _finding(method, tpl, url, resp, severity, confidence, status, title, impact):
        return Finding(
            title=title, category=CATEGORY, endpoint=method + " " + tpl,
            severity=severity, confidence=confidence, status=status, impact=impact,
            fix=("Limit the request body size (answer 413 above the limit) and "
                 "limit JSON nesting depth in the parser."),
            evidence=make_evidence(method, url, {}, resp.status_code, _text(resp)))


RESOURCE_CHECKS = [PaginationAbuseCheck(), BodySizeCheck()]
RESOURCE_CHECK_IDS = [c.id for c in RESOURCE_CHECKS]
