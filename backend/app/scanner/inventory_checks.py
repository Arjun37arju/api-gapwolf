"""Check family M: API inventory (OWASP API9, improper inventory management).

Two checks that compare what answers on the server with what the imported
endpoint list says should exist:

  inventory_common_paths  a short fixed list of common API paths (INVENTORY_PATHS)
                          that are NOT in the endpoint list but answer anyway.
  inventory_old_versions  an endpoint under /v2/ that is also reachable under
                          /v1/ (an old version nobody maintains).

This is NOT a crawler or a brute-force tool: the wordlist is short and fixed,
requests are GET only, at most len(INVENTORY_PATHS)+1 for the first check and
a handful for the second, and everything goes through the safety gate. Both
checks need an endpoint list to compare against and skip without one.
A catch-all server (unknown paths answer 200) is detected with a control path
and not reported.
"""
import re
from urllib.parse import urlsplit

from app.core.safety_gate import RequestBlocked
from app.scanner.injection_checks import _stop_if_budget
from app.scanner.input_checks import _acct, _origin, _text
from app.scanner.payloads import (
    INVENTORY_NOT_FOUND,
    INVENTORY_PATHS,
    MAX_OLD_VERSION_ENDPOINTS,
    MAX_OLD_VERSIONS_PER_ENDPOINT,
    OLD_VERSION_CONTROL,
)
from app.schemas.findings import (
    Confidence,
    Finding,
    FindingStatus,
    Outcome,
    Severity,
    make_evidence,
)
from app.services.scan_manager import BaseCheck, CheckReport

CATEGORY = "Inventory"
VERSION = re.compile(r"/v(\d{1,2})(?=/|$)")
PATH_PARAM = re.compile(r"\{[^}/]*\}")


def _known_paths(scan):
    paths = []
    for ep in scan.target.get("endpoints") or []:
        p = ep if isinstance(ep, str) else str(ep.get("path", ""))
        if p.startswith("/"):
            paths.append(p.split("?")[0])
    return paths


def _is_known(path, known):
    """True when path equals a known path, or sits under one (a prefix)."""
    path = path.rstrip("/") or "/"
    for k in known:
        k = (PATH_PARAM.sub("*", k)).rstrip("/") or "/"
        regex = "^" + re.escape(k).replace(r"\*", "[^/]+") + "(/.*)?$"
        if re.match(regex, path):
            return True
    return False


def _fill(path):
    """Every {id} placeholder becomes a plain 1 (only reads are sent)."""
    return PATH_PARAM.sub("1", path)


def _exists(status):
    return 200 <= status < 300 or status in (401, 403)


async def _get(scan, url, acct=None):
    try:
        return await scan.request("GET", url, account=acct)
    except RequestBlocked as e:
        _stop_if_budget(e)
        return None


class CommonPathsCheck(BaseCheck):
    id = "inventory_common_paths"
    name = "Inventory 1: no undocumented common paths"
    category = CATEGORY

    async def run(self, scan):
        known = _known_paths(scan)
        if not known:
            return CheckReport(Outcome.SKIPPED, "no endpoint list to compare with "
                               "(import an OpenAPI, Postman or HAR file first)")
        origin = _origin(scan)
        control = await _get(scan, origin + INVENTORY_NOT_FOUND)
        if control is None:
            return CheckReport(Outcome.SKIPPED, "the control path is outside the approved scope")
        if _exists(control.status_code) or control.status_code >= 500:
            return CheckReport(Outcome.SKIPPED, "the server answers %d for unknown paths: "
                               "a path test would be misleading" % control.status_code)
        hits, tried = [], 0
        for path in INVENTORY_PATHS:
            if _is_known(path, known):
                continue
            resp = await _get(scan, origin + path)           # no login on purpose
            if resp is None:
                continue
            tried += 1
            if _exists(resp.status_code):
                hits.append((path, resp))
        if not tried:
            return CheckReport(Outcome.SKIPPED, "every common path is in the endpoint list "
                               "or outside the approved scope")
        if not hits:
            return CheckReport(Outcome.PASSED, str(tried) + " common path(s) checked: none undocumented")
        shown = ", ".join("%s (%d)" % (p, r.status_code) for p, r in hits[:10])
        first_path, first = hits[0]
        evidence = make_evidence("GET", origin + first_path, {}, first.status_code, _text(first))
        evidence["paths"] = [{"path": p, "status": r.status_code} for p, r in hits[:10]]
        return CheckReport(Outcome.FINDING, str(len(hits)) + " undocumented path(s) answer", [Finding(
            title="Undocumented paths answer: " + shown,
            category=CATEGORY, endpoint="GET " + first_path,
            severity=Severity.LOW, confidence=Confidence.LOW, status=FindingStatus.SUSPECTED,
            impact=("These paths are not in the endpoint list you gave, but the server "
                    "answers on them (401/403 means they exist and are protected). "
                    "Forgotten or internal endpoints are a common way in. Review each one."),
            fix=("Remove endpoints that are not needed, document the rest, and keep an "
                 "up to date inventory of every path and version in production."),
            evidence=evidence)])


class OldVersionsCheck(BaseCheck):
    id = "inventory_old_versions"
    name = "Inventory 2: old API versions are retired"
    category = CATEGORY

    async def run(self, scan):
        targets = []
        for path in _known_paths(scan):
            m = VERSION.search(path)
            if m and int(m.group(1)) >= 2 and path not in [t[0] for t in targets]:
                targets.append((path, m))
        if not targets:
            return CheckReport(Outcome.SKIPPED, "no endpoint with a version of 2 or higher "
                               "in its path (for example /v2/users)")
        acct, origin = _acct(scan), _origin(scan)
        findings, tested = [], 0
        for path, m in targets[:MAX_OLD_VERSION_ENDPOINTS]:
            current = int(m.group(1))
            swap = lambda n: path[:m.start()] + "/v%d" % n + path[m.end():]
            control = await _get(scan, origin + _fill(swap(OLD_VERSION_CONTROL)), acct)
            if control is None or _exists(control.status_code) or control.status_code >= 500:
                continue                                     # catch-all or out of scope
            tested += 1
            for old in range(current - 1, max(current - 1 - MAX_OLD_VERSIONS_PER_ENDPOINT, 0), -1):
                url = origin + _fill(swap(old))
                resp = await _get(scan, url, acct)
                if resp is not None and 200 <= resp.status_code < 300:
                    ev = make_evidence("GET", url, {}, resp.status_code, _text(resp))
                    ev["current_version"], ev["old_version"] = current, old
                    findings.append(Finding(
                        title="Old API version still answers (v%d of %s)" % (old, path),
                        category=CATEGORY, endpoint="GET " + swap(old),
                        severity=Severity.MEDIUM, confidence=Confidence.MEDIUM,
                        status=FindingStatus.SUSPECTED,
                        impact=("An older version of this endpoint is still live. Old versions "
                                "often miss newer security fixes and checks. Confirm that "
                                "it is supposed to be there."),
                        fix="Retire old API versions, or give them the same fixes and access rules.",
                        evidence=ev))
                    break
        if findings:
            return CheckReport(Outcome.FINDING, str(len(findings)) + " old version(s) still answer", findings)
        if tested:
            return CheckReport(Outcome.PASSED, str(tested) + " versioned endpoint(s): no old version answers")
        return CheckReport(Outcome.SKIPPED, "the server answers for unknown versions, or they are out of scope")


INVENTORY_CHECKS = [CommonPathsCheck(), OldVersionsCheck()]
INVENTORY_CHECK_IDS = [c.id for c in INVENTORY_CHECKS]
