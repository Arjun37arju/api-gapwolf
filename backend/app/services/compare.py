"""Compare two scans of the same target: what is new, still open or resolved.

Findings are matched by fingerprint (target + check + endpoint), the same id
the false-positive memory uses, so a changed title does not break the match.

Resolved is only claimed when it is safe to: the finding was open in the old
scan, it is absent from the new scan, AND the new scan really ran that check
and it ended Passed. If the check was skipped, failed, or not run at all the
finding is listed as "not_retested" instead. A scan that did not test
something has not shown it fixed.
"""
from app.database.migrations import fingerprint
from app.scanner.scoring import CLOSED

SUMMARY_KEYS = ("new", "still_open", "resolved", "not_retested", "changed", "closed_now")
SEVERITY_RANK = {"Critical": 4, "High": 3, "Medium": 2, "Low": 1, "Info": 0}


def _fp(f, scope):
    return f.get("fingerprint") or fingerprint(
        scope, f.get("check_id", ""), f.get("endpoint", ""), f.get("category", ""), f.get("title", ""))


def _brief(f):
    return {"id": f.get("id", ""), "title": f.get("title", ""), "severity": f.get("severity", ""),
            "status": f.get("status", ""), "endpoint": f.get("endpoint", ""),
            "check_id": f.get("check_id", "")}


def _index(findings, scope):
    out = {}
    for f in findings:
        out.setdefault(_fp(f, scope), []).append(f)
    return out


def compare_scans(old, new):
    """old, new: scan dicts. Returns the comparison (no side effects)."""
    old_scope, new_scope = old.get("scope", ""), new.get("scope", "")
    same_target = bool(old_scope) and old_scope == new_scope
    old_idx, new_idx = _index(old.get("findings") or [], old_scope), \
        _index(new.get("findings") or [], new_scope)
    outcomes = {r.get("check_id"): r.get("outcome") for r in new.get("results") or []}

    result = {"old_scan": old.get("id"), "new_scan": new.get("id"), "same_target": same_target,
              "new": [], "still_open": [], "resolved": [], "not_retested": [], "changed": [],
              "closed_before": [], "closed_now": []}
    if not same_target:
        result["warning"] = ("The two scans have different targets, so nothing is matched. "
                             "Compare scans of the same target.")
        result["summary"] = {k: 0 for k in SUMMARY_KEYS}
        return result

    for fp, group in new_idx.items():
        group_open = [f for f in group if f.get("status") not in CLOSED]
        if not group_open:
            continue
        if fp not in old_idx:
            result["new"] += [_brief(f) for f in group_open]
            continue
        old_open = [f for f in old_idx[fp] if f.get("status") not in CLOSED]
        if not old_open:                        # was closed before, is open again
            result["new"] += [_brief(f) for f in group_open]
            continue
        result["still_open"] += [_brief(f) for f in group_open]
        before = max(SEVERITY_RANK.get(f.get("severity"), 0) for f in old_open)
        now = max(SEVERITY_RANK.get(f.get("severity"), 0) for f in group_open)
        if before != now:
            result["changed"].append({"fingerprint": fp, "endpoint": group_open[0].get("endpoint", ""),
                                      "old_severity": old_open[0].get("severity"),
                                      "new_severity": group_open[0].get("severity"),
                                      "finding": group_open[0].get("id", "")})

    for fp, group in old_idx.items():
        for f in group:
            if f.get("status") in CLOSED:
                result["closed_before"].append(_brief(f))
                continue
            now = new_idx.get(fp, [])
            if any(g.get("status") not in CLOSED for g in now):
                continue                        # still open: reported above
            if now:                             # a person closed it in the new scan
                result["closed_now"].append(_brief(now[0]))
                continue
            check_id = f.get("check_id")
            outcome = outcomes.get(check_id) if check_id else None
            if outcome == "Passed":
                result["resolved"].append(_brief(f))
            else:
                item = _brief(f)
                item["reason"] = ("the check was not run again" if outcome is None
                                  else "the check ended: " + str(outcome))
                result["not_retested"].append(item)
    result["summary"] = {k: len(result[k]) for k in SUMMARY_KEYS}
    return result
