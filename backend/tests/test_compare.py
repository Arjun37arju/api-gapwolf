from app.services.compare import compare_scans

SCOPE = "api.example.com:443"


def fnd(code, check_id, endpoint="GET /a", sev="High", status="suspected", title="t"):
    return {"id": code, "check_id": check_id, "endpoint": endpoint, "severity": sev, "status": status,
            "title": title, "category": "c"}


def scan(scan_id, findings, outcomes=None, scope=SCOPE):
    results = [{"check_id": c, "outcome": o} for c, o in (outcomes or {}).items()]
    return {"id": scan_id, "scope": scope, "findings": findings, "results": results}


def ids(items):
    return [i["id"] for i in items]


def test_new_still_open_and_resolved():
    old = scan("o", [fnd("API-001", "B1"), fnd("API-002", "B2", "GET /b")])
    new = scan("n", [fnd("API-001", "B1", "GET /a"), fnd("API-002", "jwt_alg_none", "POST /login")],
               {"B1": "Finding", "B2": "Passed", "jwt_alg_none": "Finding"})
    r = compare_scans(old, new)
    assert ids(r["still_open"]) == ["API-001"]
    assert ids(r["resolved"]) == ["API-002"] and r["resolved"][0]["check_id"] == "B2"
    assert [f["check_id"] for f in r["new"]] == ["jwt_alg_none"]
    assert r["summary"] == {"new": 1, "still_open": 1, "resolved": 1, "not_retested": 0, "changed": 0, "closed_now": 0}


def test_title_change_does_not_break_the_match():
    old = scan("o", [fnd("API-001", "B1", title="old wording")])
    new = scan("n", [fnd("API-001", "B1", title="new wording")], {"B1": "Finding"})
    assert compare_scans(old, new)["summary"]["still_open"] == 1


def test_absent_finding_is_resolved_only_if_its_check_passed():
    old = scan("o", [fnd("API-001", "B1")])
    for outcome, reason in (("Skipped", "ended: Skipped"), ("Error", "ended: Error"),
                            ("Needs manual check", "ended: Needs manual check")):
        r = compare_scans(old, scan("n", [], {"B1": outcome}))
        assert r["resolved"] == [] and r["not_retested"][0]["reason"].endswith(reason)
    r = compare_scans(old, scan("n", [], {}))
    assert r["not_retested"][0]["reason"] == "the check was not run again" and r["resolved"] == []


def test_old_findings_without_a_check_id_are_never_called_resolved():
    old = scan("o", [{"id": "API-001", "endpoint": "GET /a", "severity": "High", "status": "suspected",
                      "title": "t", "category": "c"}])
    r = compare_scans(old, scan("n", [], {"B1": "Passed"}))
    assert r["resolved"] == [] and len(r["not_retested"]) == 1


def test_different_targets_are_not_matched():
    r = compare_scans(scan("o", [fnd("API-001", "B1")]),
                      scan("n", [fnd("API-001", "B1")], {"B1": "Passed"}, scope="other.example:443"))
    assert r["same_target"] is False and "different targets" in r["warning"]
    assert r["summary"]["resolved"] == 0 and r["new"] == []


def test_empty_scope_is_not_treated_as_the_same_target():
    assert compare_scans(scan("o", [], scope=""), scan("n", [], scope=""))["same_target"] is False


def test_false_positives_and_fixed_are_ignored_on_both_sides():
    old = scan("o", [fnd("API-001", "B1", status="false positive"), fnd("API-002", "B2", status="fixed")])
    new = scan("n", [fnd("API-001", "B1")], {"B1": "Finding", "B2": "Passed"})
    r = compare_scans(old, new)
    assert ids(r["closed_before"]) == ["API-001", "API-002"]
    assert ids(r["new"]) == ["API-001"]                       # it was closed before, it is open again
    assert r["resolved"] == [] and r["not_retested"] == []


def test_a_finding_the_user_closed_in_the_new_scan_is_not_new_or_still_open():
    old = scan("o", [fnd("API-001", "B1")])
    new = scan("n", [fnd("API-001", "B1", status="false positive")], {"B1": "Finding"})
    r = compare_scans(old, new)
    assert r["still_open"] == [] and r["new"] == [] and r["resolved"] == [] and r["not_retested"] == []
    assert ids(r["closed_now"]) == ["API-001"] and r["summary"]["closed_now"] == 1


def test_severity_change_is_reported():
    old = scan("o", [fnd("API-001", "B1", sev="Medium")])
    new = scan("n", [fnd("API-001", "B1", sev="High")], {"B1": "Finding"})
    c = compare_scans(old, new)["changed"]
    assert c[0]["old_severity"] == "Medium" and c[0]["new_severity"] == "High"
    same = compare_scans(old, scan("n", [fnd("API-001", "B1", sev="Medium")], {"B1": "Finding"}))
    assert same["changed"] == []


def test_two_findings_on_one_endpoint_are_both_kept():
    old = scan("o", [fnd("API-001", "config_debug", "GET /docs"), fnd("API-002", "config_debug", "GET /docs")])
    new = scan("n", [fnd("API-001", "config_debug", "GET /docs")], {"config_debug": "Finding"})
    r = compare_scans(old, new)
    assert r["summary"]["still_open"] == 1 and r["summary"]["resolved"] == 0


def test_stored_fingerprint_is_used_when_present():
    old = scan("o", [dict(fnd("API-001", "B1"), fingerprint="aaaa")])
    new = scan("n", [dict(fnd("API-009", "B1", "GET /renamed"), fingerprint="aaaa")], {"B1": "Finding"})
    assert compare_scans(old, new)["summary"]["still_open"] == 1


def test_both_scans_with_no_findings():
    r = compare_scans(scan("o", []), scan("n", []))
    assert r["summary"] == {"new": 0, "still_open": 0, "resolved": 0, "not_retested": 0, "changed": 0, "closed_now": 0}
