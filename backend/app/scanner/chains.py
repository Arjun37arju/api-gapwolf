"""Attack chains: findings that are more dangerous together.

A chain is a FIXED rule written here by hand (never AI-made). Each rule lists
groups of check ids. The chain is reported when every group has at least one
open finding. Open means not a false positive and not fixed.

A chain is a hint for the person reading the report, not proof that an
attacker can really combine the findings: it says "look at these together".
"""
from app.scanner.scoring import CLOSED

CHAINS = [
    {"id": "forged-token-to-admin", "severity": "Critical",
     "title": "A forged login token could be used on admin functions",
     "groups": [
         ("Forge or fake a login token", ["jwt_alg_none", "jwt_tampered_payload",
                                          "jwt_stripped_signature", "auth_invalid_token"]),
         ("Use it on functions that need a higher role", ["bfla_matrix", "B2"]),
     ],
     "impact": "An attacker without an account could build a token and reach admin-only functions."},
    {"id": "token-theft-and-scope", "severity": "Critical",
     "title": "OAuth codes can be stolen and tokens carry extra scope",
     "groups": [
         ("Redirect the authorization code to an attacker address", ["oauth_redirect_uri"]),
         ("Get a token with more scope than the client was given", ["oauth_scope_abuse"]),
     ],
     "impact": "A stolen code or token would be worth more than it should be."},
    {"id": "map-then-escalate", "severity": "High",
     "title": "The API can be mapped from public information, then privileged functions are reachable",
     "groups": [
         ("Learn every endpoint and field", ["config_debug", "graphql_introspection",
                                             "graphql_suggestions", "inventory_common_paths"]),
         ("Reach privileged functions or fields", ["bfla_matrix", "B2", "mass_assignment"]),
     ],
     "impact": "Public docs or introspection give an attacker a ready list of targets for the access flaws."},
    {"id": "bulk-data-theft", "severity": "High",
     "title": "Other people's records can be read, and a whole table can be pulled in one request",
     "groups": [
         ("Read records that belong to someone else", ["B1", "B3", "B4", "B5"]),
         ("Ask for everything at once", ["resource_pagination"]),
     ],
     "impact": "Broken object access combined with no page limit turns a single flaw into a data dump."},
    {"id": "brute-force-amplification", "severity": "High",
     "title": "Guessing attacks are not slowed down",
     "groups": [
         ("Many operations per request", ["graphql_batching", "graphql_alias_overload"]),
         ("No effective request limit", ["rate_present", "rate_threshold", "rate_http_429"]),
     ],
     "impact": "Batching hides many password or code guesses inside one request that a limit never counts."},
    {"id": "injection-with-error-leaks", "severity": "High",
     "title": "An injection hint comes with detailed error messages",
     "groups": [
         ("Input reaches an interpreter", ["input_sqli", "inject_command", "inject_ssti",
                                           "inject_traversal", "inject_nosql"]),
         ("Errors show internals", ["input_verbose_errors", "config_errors"]),
     ],
     "impact": "Detailed errors let an attacker tune an injection quickly and read the result."},
    {"id": "cors-and-cookie-session-theft", "severity": "High",
     "title": "Another website could use a visitor's session",
     "groups": [
         ("Cross-site requests are allowed", ["config_cors", "graphql_get_csrf"]),
         ("Session cookies are weakly protected", ["config_cookies"]),
     ],
     "impact": "An open cross-site policy plus weak cookie flags makes session abuse from another site easier."},
]


def find_chains(findings):
    """findings: finding dicts with check_id, status, id. Returns matched chains."""
    open_findings = [f for f in findings if f.get("status") not in CLOSED and f.get("check_id")]
    by_check = {}
    for f in open_findings:
        by_check.setdefault(f["check_id"], []).append(f.get("id", ""))
    found = []
    for rule in CHAINS:
        steps = []
        for text, check_ids in rule["groups"]:
            codes = sorted({code for cid in check_ids for code in by_check.get(cid, [])})
            if not codes:
                steps = None
                break
            steps.append({"step": text, "findings": codes})
        if steps:
            found.append({"id": rule["id"], "title": rule["title"],
                          "severity": rule["severity"], "impact": rule["impact"],
                          "steps": steps})
    order = {"Critical": 0, "High": 1, "Medium": 2}
    return sorted(found, key=lambda c: order.get(c["severity"], 3))
