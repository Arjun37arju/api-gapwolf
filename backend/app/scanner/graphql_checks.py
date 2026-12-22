"""Check family L: GraphQL.

Five checks that share one endpoint probe:

  graphql_introspection  is the full schema readable by anyone who asks?
  graphql_suggestions    do error messages suggest field names ("Did you mean")?
                         That leaks the schema even when introspection is off.
  graphql_batching       are arrays of queries accepted in one request? One
                         request can then try many passwords or codes.
  graphql_alias_overload are 100 aliases of one field accepted in one query?
  graphql_get_csrf       are queries accepted over GET or as a form post? That
                         makes cross-site requests easier.

Safety
  * Only read-only queries are sent: {__typename} and the introspection
    header. Never a mutation, never data from the schema is requested.
  * Where the endpoint is: an imported endpoint whose path contains "graphql",
    or at most len(GRAPHQL_PATHS) well-known paths (one POST each).
  * Every request goes through scan.request() (the safety gate).
  * Not covered: query depth and cost limits (they need a schema walk that can
    load the server), subscriptions, file uploads, persisted queries.
"""
from urllib.parse import quote

from app.core.safety_gate import RequestBlocked
from app.scanner.injection_checks import _stop_if_budget
from app.scanner.input_checks import _acct, _origin, _text
from app.scanner.mass_assignment import _json
from app.scanner.payloads import (
    GRAPHQL_ALIAS_COUNT,
    GRAPHQL_BATCH_SIZE,
    GRAPHQL_INTROSPECTION,
    GRAPHQL_PATHS,
    GRAPHQL_PROBE,
    GRAPHQL_TYPO,
)
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.scan_manager import BaseCheck, CheckReport

CATEGORY = "GraphQL"
JSON_HEADERS = {"Content-Type": "application/json"}


def _candidate_paths(scan):
    found = []
    for ep in scan.target.get("endpoints") or []:
        path = ep if isinstance(ep, str) else str(ep.get("path", ""))
        if path.startswith("/") and "graphql" in path.lower() and "{" not in path \
                and path not in found:
            found.append(path)
    for p in GRAPHQL_PATHS:
        if p not in found:
            found.append(p)
    return found[:len(GRAPHQL_PATHS) + 2]


def _has_typename(resp):
    data = _json(resp)
    return (200 <= resp.status_code < 300 and isinstance(data, dict)
            and isinstance(data.get("data"), dict) and "__typename" in data["data"])


async def _post(scan, url, payload, acct):
    return await scan.request("POST", url, account=acct,
                              headers=dict(JSON_HEADERS), json_body=payload)


async def _endpoint(scan):
    """(url, account) of the GraphQL endpoint, or None. Probed once per scan."""
    cache = scan.__dict__.setdefault("_gql_ep", {})
    if "ep" in cache:
        return cache["ep"]
    acct, origin = _acct(scan), _origin(scan)
    cache["ep"] = None
    for path in _candidate_paths(scan):
        url = origin + path
        try:
            resp = await _post(scan, url, {"query": GRAPHQL_PROBE}, acct)
        except RequestBlocked as e:
            _stop_if_budget(e)
            continue
        if _has_typename(resp):
            cache["ep"] = (url, acct)
            break
    return cache["ep"]


def _finding(title, url, resp, severity, confidence, status, impact, fix, extra=None):
    evidence = make_evidence("POST", url, {}, resp.status_code, _text(resp))
    if extra:
        evidence.update(extra)
    return Finding(title=title, category=CATEGORY, endpoint="POST " + _path(url),
                   severity=severity, confidence=confidence, status=status,
                   impact=impact, fix=fix, evidence=evidence)


def _path(url):
    rest = url.split("://", 1)[-1]
    return "/" + rest.split("/", 1)[1] if "/" in rest else "/"


class _GraphQLCheck(BaseCheck):
    category = CATEGORY

    async def run(self, scan):
        ep = await _endpoint(scan)
        if ep is None:
            return CheckReport(Outcome.SKIPPED, "no GraphQL endpoint found (tried "
                               + ", ".join(_candidate_paths(scan)) + ")")
        return await self.test(scan, *ep)


class IntrospectionCheck(_GraphQLCheck):
    id = "graphql_introspection"
    name = "GraphQL 1: introspection is closed"

    async def test(self, scan, url, acct):
        resp = await _post(scan, url, {"query": GRAPHQL_INTROSPECTION}, acct)
        data = _json(resp)
        schema = data.get("data") if isinstance(data, dict) else None
        if 200 <= resp.status_code < 300 and isinstance(schema, dict) and schema.get("__schema"):
            return CheckReport(Outcome.FINDING, "introspection is open", [_finding(
                "GraphQL introspection is enabled", url, resp, Severity.LOW,
                Confidence.HIGH, FindingStatus.CONFIRMED,
                "Anyone can download the full list of types, fields and mutations. "
                "This is fine for a public API, but in production it shows attackers "
                "every hidden field.",
                "Turn introspection off in production (or require a login for it).")])
        return CheckReport(Outcome.PASSED, "introspection is not available")


class SuggestionsCheck(_GraphQLCheck):
    id = "graphql_suggestions"
    name = "GraphQL 2: no field name suggestions in errors"

    async def test(self, scan, url, acct):
        resp = await _post(scan, url, {"query": GRAPHQL_TYPO}, acct)
        if "did you mean" in _text(resp).lower():
            return CheckReport(Outcome.FINDING, "errors suggest field names", [_finding(
                "GraphQL error messages suggest field names", url, resp, Severity.LOW,
                Confidence.HIGH, FindingStatus.CONFIRMED,
                "A misspelt field gets a 'Did you mean ...' answer. An attacker can "
                "map the schema this way even when introspection is off.",
                "Turn off field suggestions in the GraphQL server for production.")])
        return CheckReport(Outcome.PASSED, "no suggestions in error messages")


class BatchingCheck(_GraphQLCheck):
    id = "graphql_batching"
    name = "GraphQL 3: query batching is limited"

    async def test(self, scan, url, acct):
        batch = [{"query": GRAPHQL_PROBE}] * GRAPHQL_BATCH_SIZE
        resp = await _post(scan, url, batch, acct)
        data = _json(resp)
        if (200 <= resp.status_code < 300 and isinstance(data, list)
                and len(data) == GRAPHQL_BATCH_SIZE):
            return CheckReport(Outcome.FINDING, "array batching is accepted", [_finding(
                "GraphQL accepts batches of queries (%d in one request)" % GRAPHQL_BATCH_SIZE,
                url, resp, Severity.LOW, Confidence.MEDIUM, FindingStatus.SUSPECTED,
                "Many operations travel in one request. Rate limits that count "
                "requests can be bypassed, for example to try many passwords or codes. "
                "Fine if the server also limits the batch size.",
                "Limit or disable array batching, and rate-limit by operation, not by request.")])
        return CheckReport(Outcome.PASSED, "batching is refused or ignored")


class AliasOverloadCheck(_GraphQLCheck):
    id = "graphql_alias_overload"
    name = "GraphQL 4: alias count is limited"

    async def test(self, scan, url, acct):
        aliases = " ".join("a%d:__typename" % i for i in range(GRAPHQL_ALIAS_COUNT))
        resp = await _post(scan, url, {"query": "{" + aliases + "}"}, acct)
        data = _json(resp)
        got = data.get("data") if isinstance(data, dict) else None
        if 200 <= resp.status_code < 300 and isinstance(got, dict) and len(got) >= GRAPHQL_ALIAS_COUNT:
            return CheckReport(Outcome.FINDING, "alias overload is accepted", [_finding(
                "GraphQL accepts %d aliases in one query" % GRAPHQL_ALIAS_COUNT,
                url, resp, Severity.LOW, Confidence.MEDIUM, FindingStatus.SUSPECTED,
                "One query can run the same field many times. With a costly field "
                "this multiplies the work and bypasses per-request limits.",
                "Set a maximum alias count or a query cost limit.")])
        return CheckReport(Outcome.PASSED, "the alias count is limited")


class GetCsrfCheck(_GraphQLCheck):
    id = "graphql_get_csrf"
    name = "GraphQL 5: queries only as JSON POST"

    async def test(self, scan, url, acct):
        accepted = []
        got = await scan.request("GET", url + "?query=" + quote(GRAPHQL_PROBE), account=acct)
        if _has_typename(got):
            accepted.append(("GET query", got))
        form = await scan.request(
            "POST", url, account=acct,
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            content="query=" + quote(GRAPHQL_PROBE))
        if _has_typename(form):
            accepted.append(("form POST", form))
        if not accepted:
            return CheckReport(Outcome.PASSED, "only JSON POST queries are accepted")
        how = " and ".join(a[0] for a in accepted)
        return CheckReport(Outcome.FINDING, how + " accepted", [_finding(
            "GraphQL accepts queries as " + how, url, accepted[0][1], Severity.LOW,
            Confidence.MEDIUM, FindingStatus.SUSPECTED,
            "A web page on another site can send these requests from a visitor's "
            "browser without a CORS check. Only queries were tested; if mutations "
            "work the same way this is a CSRF risk. Review by hand.",
            "Accept only application/json POST requests, and require a "
            "custom header or CSRF token for anything that changes data.",
            extra={"accepted_as": [a[0] for a in accepted]})])


GRAPHQL_CHECKS = [IntrospectionCheck(), SuggestionsCheck(), BatchingCheck(),
                  AliasOverloadCheck(), GetCsrfCheck()]
GRAPHQL_CHECK_IDS = [c.id for c in GRAPHQL_CHECKS]
