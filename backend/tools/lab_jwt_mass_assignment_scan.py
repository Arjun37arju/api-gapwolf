"""Run the mass assignment and JWT checks against YOUR OWN local lab.

Start the lab first on 127.0.0.1:5000 (only one lab can use port 5000), then
from the backend folder:

    $env:ALLOW_LAB_EXCEPTION = "true"
    $env:LAB_PROFILE = "vampi"          # or "own" for your own lab
    $env:LAB_USER = "name1"             # VAmPI test user (login runs through the gate)
    $env:LAB_PASS = "pass1"
    python -m tools.lab_jwt_mass_assignment_scan

Instead of LAB_USER / LAB_PASS you can give a token you already have:
    $env:LAB_TOKEN_A = "<JWT of a normal lab user>"

Switch the lab exception off again when you are done.
The token is read from the environment and is never printed. Evidence is not
printed either, so no token can show on screen.

The VAmPI paths below come from its public docs. If your build differs, edit
PROFILES. Everything stays on 127.0.0.1 and goes through the safety gate.
"""
import asyncio
import json
import os

from app.core.safety_gate import RequestBlocked, ScanContext, send_request
from app.core.settings import settings
from app.core.url_validation import clean_target_url
from app.scanner.jwt_checks import JWT_CHECKS
from app.scanner.mass_assignment import MASS_ASSIGNMENT_CHECKS
from app.services.auth_providers import AuthError
from app.services.auth_token_providers import BearerTokenProvider
from app.services.scan_manager import ScanManager

LAB = "http://127.0.0.1:" + str(settings.lab_port)

PROFILES = {
    "vampi": {
        "login": {"path": "/users/v1/login", "token_field": "auth_token"},
        "endpoints": [
            {"method": "POST", "path": "/users/v1/register",
             "json": {"username": "t{rand}", "password": "Test-pass-1",
                      "email": "t{rand}@example.test"},
             "verify_path": "/users/v1/_debug"},
            "/me",
            "/books/v1",
        ],
    },
    "own": {
        "login": None,
        "endpoints": [
            {"method": "PUT", "path": "/api/users/{id}"},
            "/api/orders/1",
            "/api/users/me",
        ],
    },
}


async def login_token(profile):
    cfg = profile["login"]
    user, password = os.environ.get("LAB_USER"), os.environ.get("LAB_PASS")
    if not (cfg and user and password):
        return None
    ctx = ScanContext(scope_host="127.0.0.1", scope_port=settings.lab_port,
                      scope_path="/", permission_confirmed=True)
    resp = await send_request(
        ctx, "POST", LAB + cfg["path"],
        headers={"Content-Type": "application/json"},
        json_body={"username": user, "password": password})
    try:
        return json.loads(resp.text).get(cfg["token_field"])
    except (ValueError, AttributeError):
        return None


async def main():
    profile = PROFILES[os.environ.get("LAB_PROFILE", "vampi")]
    token = os.environ.get("LAB_TOKEN_A")
    try:
        token = token or await login_token(profile)
        accounts = {"user_a": BearerTokenProvider(token)} if token else {}
    except (RequestBlocked, AuthError) as e:
        print("login problem:", e)
        return
    if not accounts:
        print("no token: set LAB_TOKEN_A, or LAB_USER and LAB_PASS for the vampi profile")

    target = clean_target_url(LAB + "/")
    target["endpoints"] = profile["endpoints"]
    checks = [*MASS_ASSIGNMENT_CHECKS, *JWT_CHECKS]
    mgr = ScanManager({c.id: c for c in checks})
    scan = mgr.create(target, True, [c.id for c in checks], accounts=accounts)
    mgr.start(scan.id)
    await mgr.wait(scan.id)

    print("state:", scan.state.value, "| requests:", scan.ctx.requests_made)
    if scan.error:
        print("error:", scan.error)
    print()
    for r in scan.results:
        print("%-24s %-18s %s" % (r.check_id, r.outcome.value, r.message))
    print()
    if not scan.findings:
        print("no findings")
    for f in scan.findings:
        print("%s  %-8s %-6s  %-28s [%s]" % (
            f.id, f.severity.value, f.confidence.value, f.endpoint, f.title))


if __name__ == "__main__":
    asyncio.run(main())
