"""The template is a copy-me file: it must work, but must not be registered."""
from app.scanner._check_template import TEMPLATE_CHECKS, ExampleCheck
from app.scanner.registry import full_registry
from app.schemas.findings import Outcome
from tests.helpers import FakeScan, R, run_checks


def test_template_check_runs_like_a_real_check():
    scan = FakeScan(lambda m, u, a, h, b: R(200, "{}"), url="http://127.0.0.1:5000/x")
    rep = run_checks(scan, [ExampleCheck()])[0]
    assert rep.outcome == Outcome.FINDING and scan.findings


def test_template_check_passes_when_the_endpoint_refuses():
    scan = FakeScan(lambda m, u, a, h, b: R(401))
    assert run_checks(scan, [ExampleCheck()])[0].outcome == Outcome.PASSED


def test_template_is_not_registered():
    assert TEMPLATE_CHECKS == []
    assert "example_check" not in full_registry()


def test_registry_now_holds_48_checks_with_unique_ids():
    reg = full_registry()
    assert len(reg) == 51
    assert {"mass_assignment", "jwt_alg_none", "jwt_tampered_payload",
            "jwt_stripped_signature", "jwt_no_expiry", "bfla_matrix", "inject_nosql",
            "inject_command", "inject_traversal", "inject_ssti", "resource_pagination",
            "resource_body_size", "config_cookies", "config_methods", "config_debug",
            "oauth_redirect_uri", "oauth_scope_abuse", "graphql_introspection",
            "graphql_suggestions", "graphql_batching", "graphql_alias_overload",
            "graphql_get_csrf", "inventory_common_paths", "inventory_old_versions"} <= set(reg)
