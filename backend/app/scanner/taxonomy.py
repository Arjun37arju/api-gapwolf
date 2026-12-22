"""Static tags for every check: OWASP, CWE and MITRE ATT&CK.

The tags are written here by hand and never produced by an AI model, so a
report always shows the same tags for the same check. A test makes sure every
registered check has an entry and that the id formats are valid.

  owasp_api     OWASP API Security Top 10, 2023 edition (API1:2023 ...)
  owasp_top10   OWASP Top 10 web edition 2021, used where the API list has no
                matching category (injection and input validation)
  cwe           CWE ids the weakness belongs to
  attack        MITRE ATT&CK technique ids the weakness helps an attacker with
                (loose: ATT&CK describes attacker behaviour, not bugs, so this
                is left empty where no technique fits well)

These are a best-effort reference mapping. Review them before quoting them in
a client report.
"""

API1, API2, API3 = "API1:2023", "API2:2023", "API3:2023"
API4, API5, API8, API9 = "API4:2023", "API5:2023", "API8:2023", "API9:2023"
A01, A03 = "A01:2021", "A03:2021"


def _t(api=None, top10=None, cwe=(), attack=()):
    return {"owasp_api": api, "owasp_top10": top10, "cwe": list(cwe), "attack": list(attack)}


TAGS = {
    # LLM APIs (OWASP Top 10 for LLM Applications 2025)
    "llm_prompt_injection": _t(top10="LLM01:2025 Prompt Injection", cwe=["CWE-1427"]),
    "llm_prompt_leak": _t(top10="LLM07:2025 System Prompt Leakage", cwe=["CWE-200"]),
    "llm_output_handling": _t(top10="LLM05:2025 Improper Output Handling", cwe=["CWE-79"]),
    # authentication
    "auth_no_token": _t(API2, cwe=["CWE-306"], attack=["T1190"]),
    "auth_invalid_token": _t(API2, cwe=["CWE-287"], attack=["T1190"]),
    "auth_expired_token": _t(API2, cwe=["CWE-613"], attack=["T1550.001"]),
    "auth_malformed_token": _t(API2, cwe=["CWE-287", "CWE-755"], attack=["T1190"]),
    "auth_consistency": _t(API2, cwe=["CWE-306"], attack=["T1190"]),
    "jwt_alg_none": _t(API2, cwe=["CWE-347"], attack=["T1550.001"]),
    "jwt_tampered_payload": _t(API2, cwe=["CWE-347"], attack=["T1550.001"]),
    "jwt_stripped_signature": _t(API2, cwe=["CWE-347"], attack=["T1550.001"]),
    "jwt_no_expiry": _t(API2, cwe=["CWE-613"], attack=["T1550.001"]),
    "oauth_redirect_uri": _t(API2, cwe=["CWE-601"], attack=["T1528"]),
    "oauth_scope_abuse": _t(API2, cwe=["CWE-269"]),
    # authorization
    "B1": _t(API1, cwe=["CWE-639"], attack=["T1190"]),
    "B2": _t(API5, cwe=["CWE-285"], attack=["T1190"]),
    "B3": _t(API1, cwe=["CWE-639"], attack=["T1565.001"]),
    "B4": _t(API1, cwe=["CWE-639"], attack=["T1565.001"]),
    "B5": _t(API1, cwe=["CWE-639"], attack=["T1485"]),
    "bfla_matrix": _t(API5, cwe=["CWE-285"], attack=["T1190"]),
    "mass_assignment": _t(API3, cwe=["CWE-915"], attack=["T1190"]),
    # injection and input validation
    "input_sqli": _t(top10=A03, cwe=["CWE-89"], attack=["T1190"]),
    "input_wrong_types": _t(top10=A03, cwe=["CWE-20"]),
    "input_boundary": _t(top10=A03, cwe=["CWE-20"]),
    "input_odd_params": _t(top10=A03, cwe=["CWE-20"]),
    "input_verbose_errors": _t(API8, cwe=["CWE-209"]),
    "inject_command": _t(top10=A03, cwe=["CWE-78"], attack=["T1059"]),
    "inject_ssti": _t(top10=A03, cwe=["CWE-1336"], attack=["T1190"]),
    "inject_traversal": _t(top10=A01, cwe=["CWE-22"], attack=["T1190"]),
    "inject_nosql": _t(top10=A03, cwe=["CWE-943"], attack=["T1190"]),
    # resource consumption and rate limits
    "rate_present": _t(API4, cwe=["CWE-770"], attack=["T1110"]),
    "rate_threshold": _t(API4, cwe=["CWE-770"], attack=["T1110"]),
    "rate_http_429": _t(API4, cwe=["CWE-770"]),
    "rate_recovery": _t(API4, cwe=["CWE-770"]),
    "resource_pagination": _t(API4, cwe=["CWE-770"], attack=["T1499"]),
    "resource_body_size": _t(API4, cwe=["CWE-770"], attack=["T1499"]),
    # configuration
    "config_https": _t(API8, cwe=["CWE-319"], attack=["T1040"]),
    "config_headers": _t(API8, cwe=["CWE-693"]),
    "config_cors": _t(API8, cwe=["CWE-942"]),
    "config_sensitive": _t(API3, cwe=["CWE-200"], attack=["T1213"]),
    "config_errors": _t(API8, cwe=["CWE-209"]),
    "config_cookies": _t(API8, cwe=["CWE-614", "CWE-1004"], attack=["T1539"]),
    "config_methods": _t(API8, cwe=["CWE-16"]),
    "config_debug": _t(API8, cwe=["CWE-489", "CWE-200"]),
    # GraphQL
    "graphql_introspection": _t(API8, cwe=["CWE-200"]),
    "graphql_suggestions": _t(API8, cwe=["CWE-200"]),
    "graphql_batching": _t(API4, cwe=["CWE-770"], attack=["T1110"]),
    "graphql_alias_overload": _t(API4, cwe=["CWE-770"], attack=["T1499"]),
    "graphql_get_csrf": _t(API8, cwe=["CWE-352"]),
    # inventory
    "inventory_common_paths": _t(API9, cwe=["CWE-1059"]),
    "inventory_old_versions": _t(API9, cwe=["CWE-1059"]),
}


def tags_for(check_id):
    """A copy of the tags for a check (empty tags for an unknown id)."""
    t = TAGS.get(check_id)
    if t is None:
        return {"owasp_api": None, "owasp_top10": None, "cwe": [], "attack": []}
    return {"owasp_api": t["owasp_api"], "owasp_top10": t["owasp_top10"],
            "cwe": list(t["cwe"]), "attack": list(t["attack"])}
