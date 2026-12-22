import json

import pytest

from app.reports import exporters
from app.reports.exporters import build_html, build_json, build_sarif, prepare

SECRET = "Bearer abc123SECRETtoken"


def fnd(code="API-001", check_id="B1", sev="High", status="suspected", **kw):
    f = {"id": code, "check_id": check_id, "title": "Missing ownership check", "category": "Authorization",
         "endpoint": "GET /orders/{id}", "severity": sev, "confidence": "High", "status": status,
         "impact": "Data is exposed.", "fix": "Check ownership.", "score": 6.8, "fingerprint": "ab12cd34ef56ab78",
         "tags": {"owasp_api": "API1:2023", "owasp_top10": None, "cwe": ["CWE-639"], "attack": ["T1190"]},
         "evidence": {"request": {"method": "GET", "url": "http://x/orders/2", "headers": {}},
                      "response": {"status": 200, "body": "{}"}}}
    f.update(kw)
    return f


def scan(findings=None, **kw):
    s = {"id": "scan0001", "state": "Completed", "scope": "api.example.com:443", "requests_made": 12,
         "started_at": "2026-12-01T10:00:00+00:00", "finished_at": "2026-12-01T10:01:00+00:00",
         "results": [{"check_id": "B1", "name": "BOLA / IDOR read", "outcome": "Finding", "message": "1"}],
         "findings": [fnd()] if findings is None else findings}
    s.update(kw)
    return s


# ---------------- prepare ----------------

def test_prepare_fills_risk_and_chains_and_does_not_change_the_input():
    original = scan([fnd("API-001", "jwt_alg_none"), fnd("API-002", "bfla_matrix")])
    before = json.dumps(original, sort_keys=True)
    data = prepare(original)
    assert data["risk"]["open_findings"] == 2
    assert [c["id"] for c in data["chains"]] == ["forged-token-to-admin"]
    assert json.dumps(original, sort_keys=True) == before and "chains" not in original


def test_prepare_keeps_given_risk_and_chains():
    data = prepare(scan(risk={"score": 1.0, "band": "Low", "open_findings": 1}, chains=[]))
    assert data["risk"]["score"] == 1.0 and data["chains"] == []


def test_prepare_masks_secrets_anywhere():
    data = prepare(scan([fnd(impact="leak " + SECRET, evidence={"extra": {"deep": ['{"password": "hunter2"}']}})]))
    text = json.dumps(data)
    assert "abc123SECRETtoken" not in text and "hunter2" not in text


# ---------------- JSON ----------------

def test_json_export_is_valid_and_versioned():
    out = json.loads(build_json(scan()))
    assert out["tool"] == "API-Gapwolf" and out["schema_version"] == 1 and out["generated_at"]
    assert out["scan"]["findings"][0]["check_id"] == "B1" and out["scan"]["risk"]["score"] == 6.8


def test_json_export_has_no_secrets():
    assert "abc123SECRETtoken" not in build_json(scan([fnd(fix="use " + SECRET)]))


# ---------------- HTML ----------------

EVIL = '<script>alert(1)</script><img src=x onerror=alert(2)>"\''


def test_html_escapes_every_field_and_has_no_script():
    s = scan([fnd(title=EVIL, impact=EVIL, fix=EVIL, endpoint=EVIL, triage_note=EVIL,
                  evidence={"request": {"method": "GET", "url": EVIL}, "response": {"status": 200, "body": EVIL}})],
             scope=EVIL, id=EVIL, results=[{"check_id": "x", "name": EVIL, "outcome": EVIL, "message": EVIL}])
    html = build_html(s)
    assert "<script" not in html.lower() and "<img" not in html.lower()
    assert "&lt;script&gt;" in html and "onerror" in html          # present only as escaped text
    assert 'onerror=alert' not in html.replace("&lt;img src=x onerror=alert(2)&gt;", "")


def test_html_is_self_contained_with_a_strict_policy():
    html = build_html(scan())
    assert "Content-Security-Policy" in html and "default-src 'none'" in html
    for bad in ("http://", "https://", "<link", "<script", "src="):
        assert bad not in html.replace("http://x/orders/2", "")


def test_html_sections_and_content():
    html = build_html(scan([fnd("API-001", "jwt_alg_none"), fnd("API-002", "bfla_matrix"),
                            fnd("API-003", "B2", status="false positive", triage_note="lab account")]))
    assert "Risk score" in html and "Attack chains (1)" in html and "Findings (2)" in html
    assert "Reviewed and closed (1)" in html and "lab account" in html
    assert "OWASP API1:2023 | CWE-639 | ATT&amp;CK T1190" in html


def test_html_no_findings_and_no_requests_warning():
    html = build_html(scan([], requests_made=0))
    assert "No findings were recorded" in html and "no requests were sent" in html


def test_html_sorts_by_severity():
    html = build_html(scan([fnd("API-001", sev="Low"), fnd("API-002", sev="Critical")]))
    assert html.index("API-002") < html.index("API-001")


# ---------------- SARIF ----------------

def sarif(s):
    return json.loads(build_sarif(s))


def test_sarif_structure():
    out = sarif(scan())
    assert out["version"] == "2.1.0" and out["$schema"].endswith("sarif-2.1.0.json")
    run = out["runs"][0]
    assert run["tool"]["driver"]["name"] == "API-Gapwolf"
    rule, res = run["tool"]["driver"]["rules"][0], run["results"][0]
    assert rule["id"] == "B1" and res["ruleId"] == "B1" and res["ruleIndex"] == 0
    assert res["level"] == "error"
    assert "external/cwe/cwe-639" in rule["properties"]["tags"]
    assert "external/owasp/api1:2023" in rule["properties"]["tags"]
    assert "external/mitre-attack/t1190" in rule["properties"]["tags"]
    assert rule["properties"]["security-severity"] == "6.8"
    assert res["partialFingerprints"]["gapwolfFingerprint/v1"] == "ab12cd34ef56ab78"
    loc = res["locations"][0]["logicalLocations"][0]
    assert loc["name"] == "GET /orders/{id}" and loc["fullyQualifiedName"].startswith("api.example.com:443")
    assert run["invocations"][0] == {"executionSuccessful": True, "startTimeUtc": "2026-12-01T10:00:00+00:00",
                                     "endTimeUtc": "2026-12-01T10:01:00+00:00"}


@pytest.mark.parametrize("sev,level", [("Critical", "error"), ("High", "error"), ("Medium", "warning"),
                                       ("Low", "note"), ("Info", "note"), ("Weird", "note")])
def test_sarif_levels(sev, level):
    assert sarif(scan([fnd(sev=sev)]))["runs"][0]["results"][0]["level"] == level


def test_sarif_rules_are_shared_and_take_the_highest_score():
    out = sarif(scan([fnd("API-001", "B1", score=4.0), fnd("API-002", "B1", score=8.0), fnd("API-003", "B2")]))
    rules = out["runs"][0]["tool"]["driver"]["rules"]
    assert [r["id"] for r in rules] == ["B1", "B2"]
    assert rules[0]["properties"]["security-severity"] == "8.0"
    assert [r["ruleIndex"] for r in out["runs"][0]["results"]] == [0, 0, 1]


def test_sarif_false_positive_is_suppressed_and_fixed_is_left_out():
    out = sarif(scan([fnd("API-001", status="false positive", triage_note="expected"),
                      fnd("API-002", status="fixed"), fnd("API-003")]))
    results = out["runs"][0]["results"]
    assert [r["properties"]["findingId"] for r in results] == ["API-001", "API-003"]
    assert results[0]["suppressions"] == [{"kind": "external", "status": "accepted", "justification": "expected"}]
    assert "suppressions" not in results[1]


def test_sarif_without_findings_or_times_is_still_valid_and_has_no_nulls():
    out = sarif(scan([], state="Failed", started_at="", finished_at=""))
    run = out["runs"][0]
    assert run["results"] == [] and run["invocations"] == [{"executionSuccessful": False}]
    assert "null" not in build_sarif(scan([], started_at="", finished_at=""))


def test_sarif_finding_without_a_check_id_uses_unknown_rule():
    out = sarif(scan([fnd(check_id="")]))
    assert out["runs"][0]["results"][0]["ruleId"] == "unknown"


def test_sarif_has_no_secrets():
    assert "abc123SECRETtoken" not in build_sarif(scan([fnd(impact="leak " + SECRET)]))


def test_exporters_constants():
    assert set(exporters.SARIF_LEVEL) == set(exporters.SEVERITY_ORDER)
