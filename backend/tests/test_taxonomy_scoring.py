import re

import pytest

from app.scanner.registry import full_registry
from app.scanner.scoring import band, finding_score, scan_risk
from app.scanner.taxonomy import TAGS, tags_for

API_ID = re.compile(r"^API(10|[1-9]):2023$")
TOP10_ID = re.compile(r"^A(10|0[1-9]):2021$")
CWE_ID = re.compile(r"^CWE-\d{1,4}$")
ATTACK_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


# ---------------- taxonomy ----------------

def test_every_registered_check_has_tags_and_no_stale_entries():
    assert set(TAGS) == set(full_registry())


def test_every_check_has_an_owasp_tag_and_valid_id_formats():
    for check_id, t in TAGS.items():
        assert t["owasp_api"] or t["owasp_top10"], check_id
        if t["owasp_api"]:
            assert API_ID.match(t["owasp_api"]), check_id
        if t["owasp_top10"]:
            assert TOP10_ID.match(t["owasp_top10"]) or t["owasp_top10"].startswith("LLM0"), check_id
        assert t["cwe"], check_id
        assert all(CWE_ID.match(c) for c in t["cwe"]), check_id
        assert all(ATTACK_ID.match(a) for a in t["attack"]), check_id


def test_known_mappings_spot_check():
    assert TAGS["B1"]["owasp_api"] == "API1:2023" and TAGS["B1"]["cwe"] == ["CWE-639"]
    assert TAGS["bfla_matrix"]["owasp_api"] == "API5:2023"
    assert TAGS["mass_assignment"]["owasp_api"] == "API3:2023"
    assert TAGS["inject_command"]["cwe"] == ["CWE-78"] and TAGS["inject_command"]["attack"] == ["T1059"]
    assert TAGS["resource_pagination"]["owasp_api"] == "API4:2023"
    assert TAGS["inventory_old_versions"]["owasp_api"] == "API9:2023"


def test_tags_for_returns_a_copy_and_handles_unknown():
    t = tags_for("B1")
    t["cwe"].append("CWE-1")
    assert TAGS["B1"]["cwe"] == ["CWE-639"]
    assert tags_for("nope") == {"owasp_api": None, "owasp_top10": None, "cwe": [], "attack": []}


# ---------------- scoring ----------------

@pytest.mark.parametrize("sev,conf,status,expected", [
    ("High", "High", "confirmed", 8.0),
    ("Critical", "High", "confirmed", 9.5),
    ("Medium", "Medium", "suspected", 4.2),
    ("Low", "Low", "suspected", 1.6),
    ("Low", "Low", "manual review", 1.3),
    ("High", "High", "false positive", 0.0),
    ("High", "High", "fixed", 0.0),
    ("Info", "High", "confirmed", 0.5),
])
def test_finding_score_values(sev, conf, status, expected):
    assert finding_score(sev, conf, status) == expected


def test_unknown_values_do_not_crash():
    assert finding_score("Weird", "Weird", "weird") == 0.0
    assert finding_score("High", "Weird", "confirmed") == 6.0


def test_band_edges():
    assert [band(x) for x in (0, 0.1, 3.9, 4, 6.9, 7, 9.4, 9.5, 10)] == [
        "None", "Low", "Low", "Medium", "Medium", "High", "High", "Critical", "Critical"]


def f(sev="High", conf="High", status="confirmed"):
    return {"severity": sev, "confidence": conf, "status": status}


def test_scan_risk_empty_and_closed_only():
    assert scan_risk([]) == {"score": 0.0, "band": "None", "open_findings": 0}
    assert scan_risk([f(status="false positive"), f(status="fixed")])["open_findings"] == 0


def test_scan_risk_single_and_many_findings():
    assert scan_risk([f()])["score"] == 8.0
    many = scan_risk([f()] + [f("Low", "Low", "suspected")] * 5)         # 8.0 + 0.1*(5*1.6)
    assert many["score"] == 8.8 and many["band"] == "High" and many["open_findings"] == 6


def test_scan_risk_is_capped_at_ten_and_only_next_ten_count():
    r = scan_risk([f("Critical")] * 30)
    assert r["score"] == 10.0 and r["band"] == "Critical"
    r2 = scan_risk([f("Low", "High", "confirmed")] * 40)                    # 2.5 + min(1.0, 2.5)
    assert r2["score"] == 3.5


def test_many_findings_never_lift_the_score_by_more_than_one_point():
    worst = scan_risk([f("High", "High", "confirmed")])["score"]
    pile = scan_risk([f("High", "High", "confirmed")] + [f("High", "High", "confirmed")] * 30)["score"]
    assert worst == 8.0 and pile == 9.0 and band(pile) == "High"


def test_false_positive_is_ignored_in_the_risk():
    assert scan_risk([f(), f("Critical", status="false positive")])["score"] == 8.0


def test_only_the_next_ten_findings_add_to_the_score():
    info = f("Info", "High", "confirmed")                      # 0.5 each
    assert scan_risk([f("High", "High", "confirmed")] + [info] * 40)["score"] == 8.5
