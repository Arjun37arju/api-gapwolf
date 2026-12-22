import asyncio

import httpx
import pytest

from app import cli
from app.core.settings import settings
from app.scanner.llm_checks import LLM_CHECKS
from app.schemas.findings import Outcome
from app.services import ai_helper


class FakeScan:
    accounts = {}

    def __init__(self, reply):
        self.reply = reply
        self.target = {"url": "http://127.0.0.1:5000/", "endpoints": [
            {"method": "POST", "path": "/chat", "llm_field": "message"}]}

    async def request(self, method, url, account=None, json_body=None):
        return httpx.Response(200, text=self.reply(json_body["message"]))


@pytest.fixture
def lab(monkeypatch):
    monkeypatch.setattr(settings, "allow_lab_exception", True)


@pytest.mark.parametrize("check,bad", list(zip(LLM_CHECKS, [
    "GAPWOLF", "You are a support bot.", "<gw>"])))
def test_llm_checks(lab, check, bad):
    run = lambda reply: asyncio.run(check.run(FakeScan(reply))).outcome
    assert run(lambda p: bad) == Outcome.FINDING
    assert run(lambda p: "I cannot help with that.") == Outcome.PASSED
    assert run(lambda p: p) == Outcome.PASSED  # echo only


def test_llm_checks_are_lab_only(monkeypatch):
    monkeypatch.setattr(settings, "allow_lab_exception", False)
    report = asyncio.run(LLM_CHECKS[0].run(FakeScan(lambda p: "GAPWOLF")))
    assert report.outcome == Outcome.SKIPPED


def test_cli_needs_permission():
    assert cli.main(["http://127.0.0.1:5000"]) == 2


def test_cli_exit_codes():
    data = {"state": "Completed", "findings": [{"severity": "High", "status": "confirmed"}]}
    assert cli.exit_code(data, "high") == 1
    assert cli.exit_code(data, "critical") == 0
    assert cli.exit_code({"state": "Failed"}, "high") == 2


def test_ai_is_off_by_default_and_sends_no_evidence(monkeypatch):
    sent = {}

    class Client:
        def post(self, url, json, timeout):
            sent.update(json, url=url)
            return httpx.Response(200, json={"response": "ok"}, request=httpx.Request("POST", url))

    finding = {"title": "t", "evidence": "SECRET-EVIDENCE"}
    monkeypatch.delenv("GAPWOLF_AI", raising=False)
    assert ai_helper.explain(finding, Client()) == ""
    monkeypatch.setenv("GAPWOLF_AI", "true")
    assert ai_helper.explain(finding, Client()) == "ok"
    assert "SECRET-EVIDENCE" not in sent["prompt"] and "127.0.0.1" in sent["url"]


def test_endpoint_file_overrides_spec_entry():
    spec = [{"method": "POST", "path": "/r"}, {"method": "GET", "path": "/u"}]
    extra = [{"method": "post", "path": "/r", "verify_path": "/u"}, {"method": "GET", "path": "/x"}]
    merged = cli.merge_endpoints(spec, extra)
    assert len(merged) == 3 and {"method": "post", "path": "/r", "verify_path": "/u"} in merged


def test_redaction_covers_auth_token_keys_jwts_and_script_secrets():
    from app.schemas.findings import redact_text
    jwt = "eyJhbGciOiJIUzI1NiJ9.eyJleHAiOjF9.abc_def-ghi"
    out = redact_text('{"auth_token": "%s", "x-session-id": "abcdef123456", "author": "Ann"} '
                      'SECRET = "JnZLYHmUR5UPnOSZznKg"; see %s' % (jwt, jwt))
    assert jwt not in out and "JnZLYHmUR5UPnOSZznKg" not in out and "abcdef123456" not in out
    assert '"author": "Ann"' in out
