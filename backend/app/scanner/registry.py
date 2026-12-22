from app.scanner.auth_checks import auth_registry
from app.scanner.authorization import AUTHZ_CHECKS
from app.scanner.bfla import BFLA_CHECKS
from app.scanner.config_checks import CONFIG_CHECKS
from app.scanner.graphql_checks import GRAPHQL_CHECKS
from app.scanner.hardening_checks import HARDENING_CHECKS
from app.scanner.inventory_checks import INVENTORY_CHECKS
from app.scanner.injection_checks import INJECTION_CHECKS
from app.scanner.input_checks import INPUT_CHECKS
from app.scanner.jwt_checks import JWT_CHECKS
from app.scanner.llm_checks import LLM_CHECKS
from app.scanner.mass_assignment import MASS_ASSIGNMENT_CHECKS
from app.scanner.oauth_checks import OAUTH_CHECKS
from app.scanner.rate_checks import RATE_CHECKS
from app.scanner.resource_checks import RESOURCE_CHECKS


def full_registry():
    """All real checks: A (authentication), B (authorization), C (input),
    D (rate limit), E (security configuration), F (mass assignment), G (JWT),
    H (BFLA role matrix), I (injection indicators), J (resource consumption),
    E+ (cookies, methods, debug paths) and K (OAuth)."""
    registry = dict(auth_registry())
    for check in [*AUTHZ_CHECKS, *INPUT_CHECKS, *RATE_CHECKS, *CONFIG_CHECKS,
                  *MASS_ASSIGNMENT_CHECKS, *JWT_CHECKS,
                  *BFLA_CHECKS, *INJECTION_CHECKS,
                  *RESOURCE_CHECKS, *HARDENING_CHECKS, *OAUTH_CHECKS,
              *GRAPHQL_CHECKS, *INVENTORY_CHECKS, *LLM_CHECKS]:
        registry[check.id] = check
    return registry
