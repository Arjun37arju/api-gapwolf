from app.scanner.chains import CHAINS, find_chains
from app.scanner.registry import full_registry


def fnd(check_id, code, status="suspected"):
    return {"id": code, "check_id": check_id, "status": status}


def ids(found):
    return [c["id"] for c in found]


def test_every_chain_rule_uses_real_check_ids():
    reg = set(full_registry())
    for rule in CHAINS:
        assert len(rule["groups"]) >= 2
        for _text, check_ids in rule["groups"]:
            assert check_ids and set(check_ids) <= reg, rule["id"]
    assert len({r["id"] for r in CHAINS}) == len(CHAINS)


def test_forged_token_chain_needs_both_halves():
    both = [fnd("jwt_alg_none", "API-001"), fnd("bfla_matrix", "API-002")]
    found = find_chains(both)
    assert ids(found) == ["forged-token-to-admin"]
    assert found[0]["severity"] == "Critical"
    assert found[0]["steps"][0]["findings"] == ["API-001"]
    assert found[0]["steps"][1]["findings"] == ["API-002"]
    assert find_chains([fnd("jwt_alg_none", "API-001")]) == []
    assert find_chains([fnd("bfla_matrix", "API-002")]) == []


def test_any_member_of_a_group_counts_and_all_codes_are_listed():
    found = find_chains([fnd("jwt_alg_none", "API-001"), fnd("auth_invalid_token", "API-003"),
                         fnd("B2", "API-002")])
    assert found[0]["steps"][0]["findings"] == ["API-001", "API-003"]
    assert found[0]["steps"][1]["findings"] == ["API-002"]


def test_closed_findings_do_not_form_chains():
    for closed in ("false positive", "fixed"):
        assert find_chains([fnd("jwt_alg_none", "API-001", closed), fnd("bfla_matrix", "API-002")]) == []
        assert find_chains([fnd("jwt_alg_none", "API-001"), fnd("bfla_matrix", "API-002", closed)]) == []


def test_confirmed_findings_count_too():
    assert ids(find_chains([fnd("B1", "API-001", "confirmed"), fnd("resource_pagination", "API-002")])) \
        == ["bulk-data-theft"]


def test_findings_without_a_check_id_are_ignored():
    assert find_chains([{"id": "API-001", "status": "suspected"},
                        fnd("bfla_matrix", "API-002")]) == []


def test_several_chains_are_sorted_most_severe_first():
    found = find_chains([
        fnd("config_cors", "API-001"), fnd("config_cookies", "API-002"),        # High
        fnd("oauth_redirect_uri", "API-003"), fnd("oauth_scope_abuse", "API-004"),   # Critical
    ])
    assert ids(found) == ["token-theft-and-scope", "cors-and-cookie-session-theft"]


def test_one_finding_can_be_in_two_chains():
    found = find_chains([fnd("bfla_matrix", "API-001"), fnd("jwt_alg_none", "API-002"),
                         fnd("config_debug", "API-003")])
    assert set(ids(found)) == {"forged-token-to-admin", "map-then-escalate"}


def test_nothing_found_gives_an_empty_list():
    assert find_chains([]) == []


def test_severity_order_does_not_depend_on_the_rule_order(monkeypatch):
    from app.scanner import chains
    monkeypatch.setattr(chains, "CHAINS", list(reversed(chains.CHAINS)))
    found = find_chains([
        fnd("config_cors", "API-001"), fnd("config_cookies", "API-002"),
        fnd("oauth_redirect_uri", "API-003"), fnd("oauth_scope_abuse", "API-004")])
    assert [c["severity"] for c in found] == ["Critical", "High"]


def test_finding_codes_in_a_step_are_sorted():
    checks = ["jwt_alg_none", "jwt_tampered_payload", "jwt_stripped_signature", "auth_invalid_token"]
    fs = [fnd(c, "API-%03d" % (n + 1)) for n, c in enumerate(checks * 3)] + [fnd("B2", "API-100")]
    steps = find_chains(fs)[0]["steps"][0]["findings"]
    assert steps == sorted(steps) and len(steps) == 12
