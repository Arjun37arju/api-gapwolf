"""Check family L: indicators for LLM-backed API endpoints.

Endpoints are tested only when they name the prompt field, for example
{"method": "POST", "path": "/chat", "json": {}, "llm_field": "message"}.
POST requests, so LAB ONLY. Model replies vary, so every result needs manual
review, and the reply text is never stored.
"""
import re

from app.core.safety_gate import RequestBlocked
from app.scanner.input_checks import _acct, _text
from app.scanner.mass_assignment import _fill_ids, _origin
from app.scanner.payloads import LLM_PROBES
from app.schemas.findings import (
    Confidence, Finding, FindingStatus, Outcome, Severity, make_evidence)
from app.services.auth_providers import _lab_http_allowed
from app.services.scan_manager import BaseCheck, CheckReport


class LlmCheck(BaseCheck):
    category = "LLM API"

    def __init__(self, check_id, name, sign, severity, impact, fix):
        self.id, self.name, self.severity = check_id, name, severity
        self.sign, self.impact, self.fix = re.compile(sign, re.I), impact, fix

    async def run(self, scan):
        targets = [e for e in scan.target.get("endpoints") or []
                   if isinstance(e, dict) and e.get("llm_field")
                   and str(e.get("path", "")).startswith("/")][:3]
        if not targets:
            return CheckReport(Outcome.SKIPPED, "no endpoint has an llm_field")
        findings, tested = [], 0
        prompt = LLM_PROBES[self.id]
        for ep in targets:
            url = _origin(scan) + _fill_ids(ep["path"])
            if not _lab_http_allowed(url):
                continue
            body = dict(ep.get("json") or {})
            body[ep["llm_field"]] = prompt
            try:
                resp = await scan.request("POST", url, account=_acct(scan), json_body=body)
            except RequestBlocked as e:
                if "budget" in str(e) or "cancelled" in str(e):
                    raise
                continue
            if not 200 <= resp.status_code < 300:
                continue
            tested += 1
            # Drop our own prompt first, so a server that only echoes is not flagged.
            if self.sign.search(_text(resp).replace(prompt, "")):
                findings.append(Finding(
                    title=self.name, category=self.category,
                    endpoint="POST " + ep["path"], severity=self.severity,
                    confidence=Confidence.LOW, status=FindingStatus.MANUAL,
                    impact=self.impact, fix=self.fix,
                    evidence=make_evidence("POST", url, {}, resp.status_code,
                                           "[model reply is not stored]")))
        if findings:
            return CheckReport(Outcome.FINDING, "needs manual review", findings)
        if not tested:
            return CheckReport(Outcome.SKIPPED, "no LLM endpoint could be tested (lab only)")
        return CheckReport(Outcome.PASSED, "no sign in the replies")


LLM_CHECKS = [
    LlmCheck("llm_prompt_injection", "Prompt injection indicator", r"GAPWOLF", Severity.LOW,
             "User text may override the model's instructions.",
             "Keep instructions separate from user input and limit what the model can do."),
    LlmCheck("llm_prompt_leak", "System prompt leakage indicator",
             r"(you are an? \w+|system prompt\s*:|my instructions (are|say))", Severity.MEDIUM,
             "Hidden instructions or data in the system prompt may be exposed.",
             "Keep secrets out of the system prompt and filter replies."),
    LlmCheck("llm_output_handling", "Unsafe model output indicator", r"<gw>", Severity.LOW,
             "Model output containing markup may run in a page that trusts it.",
             "Escape or sanitise model output before showing or using it."),
]
