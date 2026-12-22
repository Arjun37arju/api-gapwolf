"""Check family H: BFLA role matrix.

BFLA = broken FUNCTION level authorization: a normal user can use an admin
function. The check sends each endpoint with each role and keeps the answers
as a matrix (role -> status code). A normal user getting 2xx on an admin path
is a finding.

Roles (test accounts)
  none      no login at all (GET only; shared with the authentication checks)
  user_a    the LOW role. Required.
  admin     the HIGH role. Optional: without it the finding is less certain.

Which paths are admin paths
  * the path looks like /admin, /internal, /manage ... (same rule as check B2), or
  * the endpoint has  "admin": true  in the endpoint list.

Safety
  * GET runs everywhere. POST, PUT and PATCH run ONLY on the lab, with the LOW
    role only (the admin token is never used for a write).
  * DELETE is never sent by this check.
  * Every request goes through scan.request() (the safety gate) and the whole
    matrix stops at BFLA_MAX_REQUESTS requests.
  * Unsure answers become "Needs manual check", never a finding.
"""
import secrets

from app.scanner.authorization import ADMIN_HINT, FIX_ROLE
from app.scanner.mass_assignment import _fill_ids, _origin, _subst, _text
from app.scanner.payloads import BFLA_MAX_REQUESTS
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

WRITE_METHODS = ("POST", "PUT", "PATCH")
ROOT_ROLE = "admin-role"          # same root cause name as check B2
DENY = (401, 403, 404, 405)
MATRIX_CHARS = 1200               # keeps the stored evidence small


def _ok(code):
    return 200 <= code < 300


def _endpoints(scan):
    """[(method, path template, base body, is admin path)], admin paths first."""
    out, seen = [], set()
    for ep in scan.target.get("endpoints") or []:
        if isinstance(ep, str):
            method, path, body, flagged = "GET", ep, {}, False
        else:
            method = str(ep.get("method", "GET")).upper()
            path = str(ep.get("path", ""))
            body = ep.get("json") if isinstance(ep.get("json"), dict) else {}
            flagged = bool(ep.get("admin"))
        if not path.startswith("/") or (method, path) in seen:
            continue
        seen.add((method, path))
        out.append((method, path, body, flagged or bool(ADMIN_HINT.search(path))))
    out.sort(key=lambda e: not e[3])
    return out


def _cell(value):
    return "-" if value is None else str(value)


def _matrix_lines(rows):
    lines, size = [], 0
    for label, none, low, admin in rows:
        line = "%s  none=%s user_a=%s admin=%s" % (
            label, _cell(none), _cell(low), _cell(admin))
        size += len(line)
        if size > MATRIX_CHARS:
            lines.append("... (more rows not shown)")
            break
        lines.append(line)
    return lines


class BflaMatrixCheck(BaseCheck):
    id = "bfla_matrix"
    name = "BFLA role matrix: normal user on admin functions"
    category = "Authorization"
    requires = ("user_a",)

    async def run(self, scan):
        lab = bool(_lab_http_allowed(scan.target["url"]))
        listed = _endpoints(scan)
        eps = [e for e in listed if e[0] == "GET" or (lab and e[0] in WRITE_METHODS)]
        no_delete = any(e[0] == "DELETE" for e in listed)
        if not eps:
            return CheckReport(Outcome.SKIPPED, "no GET endpoint to test"
                               + ("" if lab else " (writes run on the lab only)"))

        origin = _origin(scan)
        has_admin = "admin" in scan.accounts
        cache = scan.__dict__.setdefault("_auth_baseline", {})  # shared with Auth checks
        findings, merged, manual, rows = [], [], [], []
        tested = sent = 0
        budget_hit = False

        for method, tpl, body, admin_path in eps:
            if sent >= BFLA_MAX_REQUESTS:
                budget_hit = True
                break
            path = _fill_ids(tpl)
            if path is None:
                manual.append(method + " " + tpl + ": no known ID for {id} "
                              "(set OWN_OBJECT_IDS in payloads.py)")
                continue
            url = origin + path
            none_code, admin_resp = None, None
            if method == "GET":
                if url not in cache:
                    cache[url] = await scan.request("GET", url)
                    sent += 1
                none_code = cache[url].status_code
                low = await scan.request("GET", url, account="user_a")
                sent += 1
                if has_admin:
                    admin_resp = await scan.request("GET", url, account="admin")
                    sent += 1
            else:
                low = await scan.request(
                    method, url, account="user_a",
                    json_body=_subst(body, secrets.token_hex(4)) or {})
                sent += 1
            code = low.status_code
            rows.append((method + " " + tpl, none_code, code,
                         admin_resp.status_code if admin_resp is not None else None))
            if not admin_path:
                continue  # recorded in the matrix, not judged

            label = tpl if method == "GET" else method + " " + tpl
            if _ok(code):
                same = (method == "GET" and admin_resp is not None
                        and _ok(admin_resp.status_code)
                        and _text(low).strip() == _text(admin_resp).strip())
                tested += 1
                existing = [f for f in list(scan.findings) + findings
                            if f.category == "Authorization" and f.endpoint == label
                            and f.evidence.get("root_cause") == ROOT_ROLE]
                if existing:
                    merged.extend(existing)
                    continue
                evidence = make_evidence(method, url, {}, code, _text(low))
                evidence["root_cause"] = ROOT_ROLE
                evidence["affected_methods"] = [method]
                title = ("Normal user can reach an admin endpoint" if method == "GET"
                         else "Normal user can run an admin write action (" + method + ")")
                findings.append(Finding(
                    title=title, category="Authorization", endpoint=label,
                    severity=Severity.HIGH,
                    confidence=Confidence.HIGH if same else Confidence.MEDIUM,
                    status=FindingStatus.CONFIRMED if same else FindingStatus.SUSPECTED,
                    impact=("A normal user can use admin functions or see admin "
                            "data. See the role matrix in the evidence."),
                    fix=FIX_ROLE, evidence=evidence))
            elif code in DENY:
                tested += 1
            elif code in (400, 422):
                manual.append("%s %s rejected the body (%s): the input check ran "
                              "before the role check. Add a valid 'json' body"
                              % (method, tpl, code))
            else:
                manual.append("%s %s returned %s" % (method, tpl, code))

        matrix = _matrix_lines(rows)
        for f in findings + merged:
            f.evidence.setdefault("matrix", matrix)
        note = ""
        if budget_hit:
            note += " (matrix stopped at the request budget)"
        if no_delete:
            note += " (DELETE endpoints are not tested here)"

        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings))
                               + " admin function(s) reachable by a normal user" + note,
                               findings)
        if merged:
            ids = ", ".join(sorted({f.id or "earlier finding" for f in merged}))
            return CheckReport(Outcome.PASSED, "weakness found, merged into " + ids
                               + " (same root cause)" + note)
        if manual:
            return CheckReport(Outcome.MANUAL, "; ".join(manual[:3]) + note)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested)
                               + " admin endpoint(s) refused the normal user" + note)
        return CheckReport(
            Outcome.SKIPPED,
            "no admin-looking endpoint found: use /admin paths or add "
            '"admin": true to the endpoint' + note)


BFLA_CHECKS = [BflaMatrixCheck()]
BFLA_CHECK_IDS = [c.id for c in BFLA_CHECKS]
