"""A transparent 0-10 risk score for findings and scans.

It is CVSS-STYLE, not real CVSS: CVSS needs attack vector, complexity and
impact inputs a black-box scan cannot know. This score uses only three things
every finding already has, so anyone can recompute it by hand:

    finding score = severity base x confidence factor x status factor

    severity base     Critical 9.5, High 8.0, Medium 5.5, Low 2.5, Info 0.5
    confidence        High 1.0, Medium 0.9, Low 0.75
    status            confirmed 1.0, suspected 0.85, manual review 0.7,
                      false positive 0, fixed 0

A scan score starts from its highest finding score and adds 0.1 for every
point of the next ten findings (many findings raise the risk a little), but
never more than 1.0 in total and never above 10. So a pile of small findings
cannot make a scan look worse than its worst finding by a whole band.
The band names are fixed: >=9.5 Critical, >=7 High, >=4 Medium, >0 Low.
"""
BASE = {"Critical": 9.5, "High": 8.0, "Medium": 5.5, "Low": 2.5, "Info": 0.5}
CONFIDENCE = {"High": 1.0, "Medium": 0.9, "Low": 0.75}
STATUS = {"confirmed": 1.0, "suspected": 0.85, "manual review": 0.7,
          "false positive": 0.0, "fixed": 0.0}
CLOSED = ("false positive", "fixed")


def finding_score(severity, confidence, status):
    """Score for one finding. All three arguments are the text values."""
    value = BASE.get(str(severity), 0.0) * CONFIDENCE.get(str(confidence), 0.75) \
        * STATUS.get(str(status), 0.85)
    return round(value, 1)


def band(score):
    if score >= 9.5:
        return "Critical"
    if score >= 7:
        return "High"
    if score >= 4:
        return "Medium"
    if score > 0:
        return "Low"
    return "None"


def scan_risk(findings):
    """findings: list of finding dicts (with severity, confidence, status)."""
    scores = sorted((finding_score(f.get("severity"), f.get("confidence"), f.get("status"))
                     for f in findings), reverse=True)
    scores = [s for s in scores if s > 0]       # closed findings score 0 and drop out here
    if not scores:
        return {"score": 0.0, "band": "None", "open_findings": 0}
    total = min(10.0, scores[0] + min(1.0, 0.1 * sum(scores[1:11])))
    total = round(total, 1)
    return {"score": total, "band": band(total), "open_findings": len(scores)}
