"""Check family F: Mass assignment.

One check. It sends a write request (POST, PUT or PATCH) that carries extra
privileged fields such as role and is_admin, then looks for those fields with
the injected values in the reply and in a follow-up GET.

Safety
  * Write requests run ONLY on the lab (same rule as the authorization write
    checks: ALLOW_LAB_EXCEPTION on and the lab port).
  * Every request goes through scan.request(), so the safety gate approves it.
  * Fixed fake values from app/scanner/payloads.py. A field that already had
    the value before the test is ignored, so it is never a false alarm.
  * At most 3 requests per endpoint and MAX_ENDPOINTS endpoints.

Endpoint keys (method and path are needed, the rest is optional)
  json         a valid base body for this endpoint
  verify_path  GET path that shows the object after the write
               (default: same path for PUT/PATCH, the Location header for POST)
"{rand}" inside json, path or verify_path becomes a fresh random value for each
test, so repeated scans do not collide on unique fields such as username.
"""
import json
import re
import secrets
from urllib.parse import urlsplit

from app.scanner.payloads import (
    MASS_ASSIGNMENT_FIELDS,
    MASS_ASSIGNMENT_METHODS,
    OWN_OBJECT_IDS,
)
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.auth_providers import _lab_http_allowed
from app.services.scan_manager import BaseCheck, CheckReport

MAX_ENDPOINTS = 4
CATEGORY = "Mass assignment"
ID_PARAM = re.compile(r"\{[^}/]+\}")
WRITE_METHODS = ("PUT", "PATCH")

IMPACT = ("A normal user can set privileged fields such as role or is_admin "
          "through a normal write request. This can lead to an admin account "
          "or to changed data that the user must not control.")
FIX = ("Accept only a fixed list of fields on every write endpoint (an "
       "allow-list or a separate input model). Never copy request data "
       "straight into the database model, and set role and admin flags on "
       "the server only.")


def _origin(scan):
    p = urlsplit(scan.target["url"])
    return p.scheme + "://" + p.netloc


def _acct(scan):
    return "user_a" if "user_a" in scan.accounts else None


def _text(resp):
    text = getattr(resp, "text", None)
    if isinstance(text, str):
        return text
    body = getattr(resp, "body", b"") or b""
    if isinstance(body, bytes):
        return body.decode("utf-8", errors="replace")
    return str(body)


def _json(resp):
    try:
        return json.loads(_text(resp))
    except (ValueError, RecursionError):
        return None


def _headers(resp):
    try:
        return {str(k).lower(): str(v) for k, v in (resp.headers or {}).items()}
    except Exception:
        return {}


def _ok(resp):
    return 200 <= resp.status_code < 300


def _subst(value, rand):
    if isinstance(value, str):
        return value.replace("{rand}", rand)
    if isinstance(value, dict):
        return {k: _subst(v, rand) for k, v in value.items()}
    if isinstance(value, list):
        return [_subst(v, rand) for v in value]
    return value


def _fill_ids(path):
    """Fill ONE {id} placeholder with the ID of user_a's own object."""
    if not ID_PARAM.search(path):
        return path
    if len(ID_PARAM.findall(path)) != 1:
        return None
    m = re.search(r"/([^/{}]+)/\{[^}/]+\}", path)
    resource = m.group(1) if m else "*"
    obj_id = OWN_OBJECT_IDS.get(resource) or OWN_OBJECT_IDS.get("*")
    if not obj_id:
        return None
    return ID_PARAM.sub(lambda _m: str(obj_id), path)


def _targets(scan):
    """[(method, path template, base body, verify path)] for write endpoints."""
    out, seen = [], set()
    for ep in scan.target.get("endpoints") or []:
        if not isinstance(ep, dict):
            continue
        method = str(ep.get("method", "")).upper()
        path = str(ep.get("path", ""))
        if method not in MASS_ASSIGNMENT_METHODS or not path.startswith("/"):
            continue
        if (method, path) in seen:
            continue
        seen.add((method, path))
        body = ep.get("json") if isinstance(ep.get("json"), dict) else {}
        verify = ep.get("verify_path")
        verify = verify if isinstance(verify, str) and verify.startswith("/") else None
        out.append((method, path, body, verify))
    return out[:MAX_ENDPOINTS]


def _walk(data, depth=0):
    if depth > 6:
        return
    if isinstance(data, dict):
        yield data
        for v in data.values():
            yield from _walk(v, depth + 1)
    elif isinstance(data, list):
        for v in data[:200]:
            yield from _walk(v, depth + 1)


def _same(a, b):
    return type(a) is type(b) and a == b  # True must not match 1


def _landed(data, ident, injected):
    """Injected fields that show up with the injected value.
    With an ident (the random value) only objects that contain it count, so a
    list endpoint cannot be fooled by somebody else's row."""
    found = {}
    for d in _walk(data):
        if ident and not any(isinstance(v, (str, int)) and ident in str(v)
                             for v in d.values()):
            continue
        for key, value in injected.items():
            if key in d and _same(d[key], value):
                found[key] = value
    return found


def _drop(found, before):
    return {k: v for k, v in found.items() if k not in before}


class MassAssignmentCheck(BaseCheck):
    id = "mass_assignment"
    name = "Mass assignment: privileged fields accepted"
    category = CATEGORY

    async def run(self, scan):
        if not _lab_http_allowed(scan.target["url"]):
            return CheckReport(Outcome.SKIPPED, "write tests run on the lab only")
        targets = _targets(scan)
        if not targets:
            return CheckReport(Outcome.SKIPPED,
                               "no POST, PUT or PATCH endpoint in the spec")
        acct = _acct(scan)
        origin = _origin(scan)
        findings, manual, tested = [], [], 0

        for method, tpl, base_body, verify_tpl in targets:
            rand = secrets.token_hex(4)
            label = method + " " + tpl
            path = _fill_ids(tpl.replace("{rand}", rand))
            if path is None:
                manual.append(label + ": no known ID for {id} (set OWN_OBJECT_IDS in payloads.py)")
                continue
            body = _subst(base_body, rand)
            extras = {k: v for k, v in MASS_ASSIGNMENT_FIELDS.items() if k not in body}
            if not extras:
                continue
            url = origin + path
            used_rand = ("{rand}" in tpl or "{rand}" in json.dumps(base_body)
                         or "{rand}" in (verify_tpl or ""))
            ident = rand if used_rand else None

            verify_url = None
            if verify_tpl:
                vpath = _fill_ids(verify_tpl.replace("{rand}", rand))
                verify_url = origin + vpath if vpath else None
            elif method in WRITE_METHODS:
                verify_url = url

            before = {}
            if method in WRITE_METHODS and verify_url:
                base = await scan.request("GET", verify_url, account=acct)
                if _ok(base):
                    before = _landed(_json(base), ident, extras)
                else:
                    verify_url = None  # this path cannot be read back

            resp = await scan.request(method, url, account=acct,
                                      json_body={**body, **extras})
            code = resp.status_code
            if code in (401, 403):
                tested += 1
                continue
            if code in (404, 405):
                continue
            if code in (400, 422):
                manual.append(label + " rejected the body (" + str(code)
                              + "): add a valid 'json' body for this endpoint")
                continue
            if not _ok(resp):
                manual.append(label + " returned " + str(code))
                continue
            tested += 1

            reflected = _drop(_landed(_json(resp), ident, extras), before)
            if verify_url is None and method == "POST":
                loc = _headers(resp).get("location", "")
                if loc.startswith("/"):
                    verify_url = origin + loc
            persisted = {}
            if verify_url:
                check = await scan.request("GET", verify_url, account=acct)
                if _ok(check):
                    persisted = _drop(_landed(_json(check), ident, extras), before)

            if persisted or reflected:
                findings.append(self._finding(
                    method, tpl, url, resp, extras, persisted, reflected))

        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " endpoint(s) accept privileged fields", findings)
        if manual:
            return CheckReport(Outcome.MANUAL, "; ".join(manual[:3]))
        if tested:
            return CheckReport(Outcome.PASSED, str(tested)
                               + " endpoint(s) ignored or refused the extra fields")
        return CheckReport(Outcome.SKIPPED,
                           "no write endpoint answered the test request")

    @staticmethod
    def _finding(method, tpl, url, resp, extras, persisted, reflected):
        confirmed = bool(persisted)
        fields = sorted(persisted or reflected)
        evidence = make_evidence(method, url, {}, resp.status_code, _text(resp))
        evidence["injected_fields"] = sorted(extras)
        evidence["persisted_fields"] = sorted(persisted)
        evidence["reflected_fields"] = sorted(reflected)
        impact = IMPACT
        if not confirmed:
            impact += (" The fields came back in the reply but a follow-up read "
                       "did not show them: check by hand that they were really saved.")
        return Finding(
            title="Mass assignment: server accepts privileged fields ("
                  + ", ".join(fields) + ")",
            category=CATEGORY,
            endpoint=method + " " + tpl,
            severity=Severity.HIGH if confirmed else Severity.MEDIUM,
            confidence=Confidence.HIGH if confirmed else Confidence.MEDIUM,
            status=FindingStatus.CONFIRMED if confirmed else FindingStatus.SUSPECTED,
            impact=impact,
            fix=FIX,
            evidence=evidence,
        )


MASS_ASSIGNMENT_CHECKS = [MassAssignmentCheck()]
MASS_ASSIGNMENT_CHECK_IDS = [c.id for c in MASS_ASSIGNMENT_CHECKS]
