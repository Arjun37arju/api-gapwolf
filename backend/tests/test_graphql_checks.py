import json
from urllib.parse import parse_qs, urlsplit

import httpx
import pytest

from app.core.safety_gate import RequestBlocked
from app.scanner.graphql_checks import (
    GRAPHQL_CHECKS, AliasOverloadCheck, BatchingCheck, GetCsrfCheck,
    IntrospectionCheck, SuggestionsCheck, _candidate_paths,
)
from app.scanner.payloads import GRAPHQL_ALIAS_COUNT, GRAPHQL_BATCH_SIZE
from app.schemas.findings import Confidence, FindingStatus, Outcome, Severity
from tests.helpers import (
    FakeScan, PUBLIC_IP, R, make_target, new_mock, run_checks, run_scan_with_respx,
)


@pytest.fixture(autouse=True)
def temp_audit(tmp_path, monkeypatch):
    monkeypatch.setattr("app.core.audit.AUDIT_LOG", tmp_path / "audit.log")


def answer(query, strict=False, allow_batch=True, allow_get=True, intro=True,
           suggest=True, max_alias=10**6, **_ignored):
    """What a small GraphQL server says to one query string."""
    if query.strip() == "{__typename}":
        return {"data": {"__typename": "Query"}}
    if query.startswith("{__schema"):
        if intro:
            return {"data": {"__schema": {"queryType": {"name": "Query"}}}}
        return {"errors": [{"message": "introspection is disabled"}]}
    if "__typenam}" in query:
        msg = 'Cannot query field "__typenam" on type "Query". Did you mean "__typename"?' if suggest \
            else 'Cannot query field "__typenam" on type "Query".'
        return {"errors": [{"message": msg}]}
    if "a0:__typename" in query:
        n = query.count("__typename")
        if n > max_alias:
            return {"errors": [{"message": "too many aliases"}]}
        return {"data": {"a%d" % i: "Query" for i in range(n)}}
    return {"errors": [{"message": "unknown"}]}


def server(**kw):
    def handler(method, url, account, headers, body):
        path = urlsplit(url).path
        if path != "/graphql":
            return R(404, "not found")
        if method == "GET":
            if not kw.get("allow_get", True):
                return R(405, "no")
            q = parse_qs(urlsplit(url).query).get("query", [""])[0]
            return R(200, json.dumps(answer(q, **kw)))
        ctype = headers.get("Content-Type", "")
        if "json" not in ctype:
            if not kw.get("allow_form", True):
                return R(415, "json only")
            return R(200, json.dumps({"data": {"__typename": "Query"}}))
        if isinstance(body, list):
            if not kw.get("allow_batch", True):
                return R(400, json.dumps({"errors": [{"message": "batching disabled"}]}))
            return R(200, json.dumps([answer(b["query"], **kw) for b in body]))
        return R(200, json.dumps(answer(body["query"], **kw)))
    return handler


def scan_for(handler, endpoints=None, accounts=None):
    return FakeScan(handler, url="http://api.example.com/", endpoints=endpoints or [],
                    accounts=accounts or {})


def run_one(check, scan):
    return run_checks(scan, [check])[0]


OPEN = dict(allow_get=True, allow_form=True)
LOCKED = dict(allow_get=False, allow_form=False, allow_batch=False, intro=False,
              suggest=False, max_alias=15)


# ---------------- endpoint discovery ----------------

def test_candidate_paths_imported_graphql_path_comes_first():
    scan = scan_for(None, endpoints=[{"method": "POST", "path": "/v2/graphql"}, "/other"])
    assert _candidate_paths(scan)[0] == "/v2/graphql"


def test_candidate_paths_skip_templated_paths():
    scan = scan_for(None, endpoints=[{"method": "POST", "path": "/graphql/{id}"}])
    assert "/graphql/{id}" not in _candidate_paths(scan)


def test_no_endpoint_found_skips_every_check():
    scan = scan_for(lambda *a: R(404, "nf"))
    reports = run_checks(scan, GRAPHQL_CHECKS)
    assert {r.outcome for r in reports} == {Outcome.SKIPPED}
    assert len(scan.calls) == 4                      # one probe per well-known path, shared


def test_probe_is_shared_between_checks():
    scan = scan_for(server(**OPEN))
    run_checks(scan, [IntrospectionCheck(), SuggestionsCheck()])
    probes = [c for c in scan.calls if c["json"] == {"query": "{__typename}"}]
    assert len(probes) == 1


def test_endpoint_with_a_non_graphql_200_is_not_taken():
    scan = scan_for(lambda *a: R(200, "<html>hello</html>"))
    assert run_one(IntrospectionCheck(), scan).outcome == Outcome.SKIPPED


def test_blocked_probe_path_is_skipped_but_budget_stops():
    def blocked(*a):
        raise RequestBlocked("path is outside the approved scope")
    assert run_one(IntrospectionCheck(), scan_for(blocked)).outcome == Outcome.SKIPPED

    def over(*a):
        raise RequestBlocked("request budget used up")
    with pytest.raises(RequestBlocked):
        run_one(IntrospectionCheck(), scan_for(over))


# ---------------- individual checks: open server ----------------

def test_introspection_open_is_confirmed_low():
    rep = run_one(IntrospectionCheck(), scan_for(server(**OPEN)))
    f = rep.findings[0]
    assert rep.outcome == Outcome.FINDING
    assert f.severity == Severity.LOW and f.status == FindingStatus.CONFIRMED
    assert f.endpoint == "POST /graphql" and f.category == "GraphQL"


def test_suggestions_found():
    rep = run_one(SuggestionsCheck(), scan_for(server(**OPEN)))
    assert rep.outcome == Outcome.FINDING and rep.findings[0].confidence == Confidence.HIGH


def test_batching_accepted_is_suspected_low():
    scan = scan_for(server(**OPEN))
    rep = run_one(BatchingCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    assert rep.findings[0].status == FindingStatus.SUSPECTED
    batch = next(c["json"] for c in scan.calls if isinstance(c["json"], list))
    assert len(batch) == GRAPHQL_BATCH_SIZE


def test_alias_overload_accepted():
    scan = scan_for(server(**OPEN))
    rep = run_one(AliasOverloadCheck(), scan)
    assert rep.outcome == Outcome.FINDING
    q = next(c["json"]["query"] for c in scan.calls if "a0:" in str(c["json"]))
    assert q.count("__typename") == GRAPHQL_ALIAS_COUNT


def test_get_and_form_accepted_found_with_both_named():
    rep = run_one(GetCsrfCheck(), scan_for(server(**OPEN)))
    f = rep.findings[0]
    assert "GET query and form POST" in f.title
    assert f.evidence["accepted_as"] == ["GET query", "form POST"]


def test_only_get_accepted():
    rep = run_one(GetCsrfCheck(), scan_for(server(allow_form=False)))
    assert "GET query" in rep.findings[0].title and "form" not in rep.findings[0].title


# ---------------- individual checks: locked server ----------------

@pytest.mark.parametrize("check", [IntrospectionCheck, SuggestionsCheck, BatchingCheck,
                                   AliasOverloadCheck, GetCsrfCheck])
def test_locked_server_passes(check):
    rep = run_one(check(), scan_for(server(**LOCKED)))
    assert rep.outcome == Outcome.PASSED and not rep.findings


def test_alias_limit_at_exactly_the_count_is_still_flagged_one_below_is_not():
    assert run_one(AliasOverloadCheck(), scan_for(server(max_alias=GRAPHQL_ALIAS_COUNT))).outcome == Outcome.FINDING
    assert run_one(AliasOverloadCheck(), scan_for(server(max_alias=GRAPHQL_ALIAS_COUNT - 1))).outcome == Outcome.PASSED


def test_batch_reply_of_wrong_length_is_not_a_finding():
    def short(method, url, account, headers, body):
        if isinstance(body, list):
            return R(200, json.dumps([{"data": {"__typename": "Query"}}]))
        return R(200, json.dumps(answer(body["query"])))
    assert run_one(BatchingCheck(), scan_for(short)).outcome == Outcome.PASSED


def test_graphql_200_with_errors_only_is_not_an_open_introspection():
    assert run_one(IntrospectionCheck(), scan_for(server(intro=False))).outcome == Outcome.PASSED


# ---------------- safety ----------------

def test_only_read_only_queries_are_ever_sent():
    scan = scan_for(server(**OPEN))
    run_checks(scan, GRAPHQL_CHECKS)
    sent = []
    for c in scan.calls:
        body = c["json"]
        sent += [b["query"] for b in body] if isinstance(body, list) else \
            [body["query"]] if body else []
    assert sent and not any("mutation" in q.lower() for q in sent)
    assert {c["method"] for c in scan.calls} == {"GET", "POST"}


def test_request_count_is_small():
    scan = scan_for(server(**OPEN))
    run_checks(scan, GRAPHQL_CHECKS)
    assert len(scan.calls) <= 12


def test_uses_user_a_when_present():
    scan = scan_for(server(**OPEN), accounts={"user_a": object()})
    run_checks(scan, [IntrospectionCheck()])
    assert {c["account"] for c in scan.calls} == {"user_a"}


def test_list_and_categories():
    assert [c.id for c in GRAPHQL_CHECKS] == [
        "graphql_introspection", "graphql_suggestions", "graphql_batching",
        "graphql_alias_overload", "graphql_get_csrf"]
    assert all(c.category == "GraphQL" for c in GRAPHQL_CHECKS)


# ---------------- through the real gate ----------------

def test_whole_family_through_the_gate_open_and_locked():
    def run(kw):
        target = make_target("http://api.example.com/", [])

        def reply(request):
            body = json.loads(request.content) if request.content and \
                "json" in request.headers.get("content-type", "") else None
            if request.method == "GET":
                q = request.url.params.get("query", "")
                return httpx.Response(200, json=answer(q, **kw)) if kw.get("allow_get", True) \
                    else httpx.Response(405)
            if request.url.path != "/graphql":
                return httpx.Response(404)
            if body is None:
                return httpx.Response(200, json={"data": {"__typename": "Query"}}) \
                    if kw.get("allow_form", True) else httpx.Response(415)
            if isinstance(body, list):
                return httpx.Response(200, json=[answer(b["query"], **kw) for b in body]) \
                    if kw.get("allow_batch", True) else httpx.Response(400, json={"errors": []})
            return httpx.Response(200, json=answer(body["query"], **kw))
        with new_mock() as mock:
            mock.route(host=PUBLIC_IP).mock(side_effect=reply)
            return run_scan_with_respx(mock, GRAPHQL_CHECKS, target)
    open_scan, locked_scan = run(OPEN), run(LOCKED)
    assert {r.outcome for r in open_scan.results} == {Outcome.FINDING}
    assert {r.outcome for r in locked_scan.results} == {Outcome.PASSED}


def test_200_data_without_typename_is_not_a_graphql_endpoint():
    assert run_one(IntrospectionCheck(), scan_for(lambda *a: R(200, '{"data": {"x": 1}}'))).outcome == Outcome.SKIPPED


def test_introspection_with_empty_schema_value_passes():
    def handler(method, url, account, headers, body):
        if body and body["query"].startswith("{__schema"):
            return R(200, json.dumps({"data": {"__schema": None}}))
        return R(200, json.dumps(answer(body["query"])))
    assert run_one(IntrospectionCheck(), scan_for(handler)).outcome == Outcome.PASSED


def test_alias_reply_with_fewer_results_than_asked_passes():
    def handler(method, url, account, headers, body):
        if "a0:" in body["query"]:
            return R(200, json.dumps({"data": {"a0": "Query", "a1": "Query"}}))
        return R(200, json.dumps(answer(body["query"])))
    assert run_one(AliasOverloadCheck(), scan_for(handler)).outcome == Outcome.PASSED
