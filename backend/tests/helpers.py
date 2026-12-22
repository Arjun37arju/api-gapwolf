"""Shared test helpers for the v2 checks.

* R, FakeScan, run_checks   fast unit tests: no network, no gate
* make_jwt                  builds a JWT-shaped test token (fake signature)
* run_scan_with_respx       full path: ScanManager + safety gate + respx mock
"""
import asyncio
import base64
import json

import respx

from app.core.url_validation import clean_target_url
from app.schemas.findings import Outcome
from app.services.scan_manager import CheckReport, ScanManager

PUBLIC_IP = "93.184.216.34"


class R:
    def __init__(self, status, text="", headers=None):
        self.status_code, self.text, self.headers = status, text, headers or {}


class FakeProvider:
    """Stands in for a BearerTokenProvider in unit tests."""

    def __init__(self, token):
        self._token = token

    def _current_token(self):
        return self._token


class FakeScan:
    """handler(method, url, account, headers, json_body) -> R"""

    def __init__(self, handler, url="http://127.0.0.1:5000/api", endpoints=None,
                 accounts=None):
        self.handler = handler
        self.target = {"url": url, "endpoints": endpoints or []}
        self.accounts = accounts if accounts is not None else {}
        self.findings, self.calls = [], []

    async def request(self, method, url, account=None, variant="valid",
                      headers=None, json_body=None, content=None):
        self.calls.append({"method": method, "url": url, "account": account,
                           "headers": headers or {}, "json": json_body,
                           "content": content})
        return self.handler(method, url, account, headers or {}, json_body)

    def add_finding(self, f):
        f.id = "API-%03d" % (len(self.findings) + 1)
        self.findings.append(f)


def run_checks(scan, checks):
    """Run checks like the scan manager does (skip when an account is missing)."""
    async def go():
        reports = []
        for check in checks:
            if [a for a in check.requires if a not in scan.accounts]:
                rep = CheckReport(Outcome.SKIPPED, "test account missing")
            else:
                rep = await check.run(scan)
            for f in rep.findings:
                scan.add_finding(f)
            reports.append(rep)
        return reports
    return asyncio.run(go())


def _b64(obj):
    raw = json.dumps(obj, separators=(",", ":")).encode()
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def make_jwt(claims=None, alg="HS256", signature="fakesignatureAAAA"):
    """A JWT-shaped test token. The signature is fake: tests never need a secret."""
    claims = {"sub": "1", "exp": 4102444800} if claims is None else claims
    return _b64({"alg": alg, "typ": "JWT"}) + "." + _b64(claims) + "." + signature


# ---------- full path through the safety gate ----------

def fixed_resolver(host, port):
    return [PUBLIC_IP]


def new_mock():
    return respx.mock(assert_all_called=False)


def run_scan_with_respx(mock, checks, target, accounts=None, resolver=fixed_resolver):
    """Run checks through ScanManager and the real safety gate against a respx mock."""
    registry = {c.id: c for c in checks}

    async def scenario():
        mgr = ScanManager(registry)
        scan = mgr.create(target, True, list(registry), accounts=accounts,
                          resolver=resolver)
        mgr.start(scan.id)
        await mgr.wait(scan.id)
        return scan

    with mock:
        return asyncio.run(scenario())


def make_target(url, endpoints):
    target = clean_target_url(url)
    target["endpoints"] = endpoints
    return target
