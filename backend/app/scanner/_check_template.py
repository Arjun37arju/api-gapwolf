"""CHECK TEMPLATE: copy this file for every new check, then edit.

    copy   app/scanner/_check_template.py  ->  app/scanner/my_checks.py
    1. Rename the class, set id / name / category.
    2. Put every test value in app/scanner/payloads.py (never inline).
    3. Send requests ONLY with scan.request(...)  (that is the safety gate).
    4. Return a CheckReport. Findings need severity, confidence, impact, fix.
    5. Add MY_CHECKS to app/scanner/registry.py.
    6. Copy tests/test_check_template.py: one vulnerable and one safe mock test.
    7. Add the OWASP / CWE tags and the fix text (tags are static, never AI-made).

This file registers nothing by itself: TEMPLATE_CHECKS stays empty on purpose.
"""
from urllib.parse import urlsplit

from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.scan_manager import BaseCheck, CheckReport


def _origin(scan):
    p = urlsplit(scan.target["url"])
    return p.scheme + "://" + p.netloc


def _acct(scan):
    return "user_a" if "user_a" in scan.accounts else None


class ExampleCheck(BaseCheck):
    id = "example_check"
    name = "Example: replace me"
    category = "Example"
    requires = ()  # e.g. ("user_a",) - the manager marks the check Skipped without it

    async def run(self, scan):
        url = _origin(scan) + (urlsplit(scan.target["url"]).path or "/")
        resp = await scan.request("GET", url, account=_acct(scan))

        if resp.status_code in (401, 403):
            return CheckReport(Outcome.PASSED, "endpoint refused the request")
        if resp.status_code == 404:
            return CheckReport(Outcome.SKIPPED, "endpoint not found")

        finding = Finding(
            title="Example finding",
            category=self.category,
            endpoint="GET " + (urlsplit(url).path or "/"),
            severity=Severity.INFO,
            confidence=Confidence.LOW,
            status=FindingStatus.SUSPECTED,
            impact="What can go wrong, in one sentence.",
            fix="What to change, in one sentence.",
            evidence=make_evidence("GET", url, {}, resp.status_code,
                                   getattr(resp, "text", "")),
        )
        return CheckReport(Outcome.FINDING, "example", [finding])


TEMPLATE_CHECKS = []  # real check files list their checks here: [ExampleCheck()]
