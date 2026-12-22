"""JSON, HTML and SARIF exports of a scan. (The PDF is in pdf_report.py.)

All three work on the scan dict the API returns. Evidence in it is already
masked; it is masked again here as a last safeguard. The HTML file is one
self-contained page: no scripts, no external files, every value escaped, and a
Content-Security-Policy that blocks anything else.
"""
import json
from datetime import datetime, timezone
from html import escape

from app.scanner.chains import find_chains
from app.scanner.scoring import CLOSED, scan_risk
from app.schemas.findings import redact_text

TOOL_NAME = "API-Gapwolf"
SCHEMA_VERSION = 1
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
SARIF_LEVEL = {"Critical": "error", "High": "error", "Medium": "warning", "Low": "note", "Info": "note"}
SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_BG = {"Critical": "#7f1d1d", "High": "#b91c1c", "Medium": "#c2410c",
               "Low": "#a16207", "Info": "#475569"}


def _now():
    return datetime.now(timezone.utc).isoformat()


def _mask(value, depth=0):
    if depth > 8:
        return "..."
    if isinstance(value, dict):
        return {str(k): _mask(v, depth + 1) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_mask(v, depth + 1) for v in value]
    if isinstance(value, str):
        return redact_text(value)
    return value


def prepare(scan):
    """A masked copy of the scan with risk and chains filled in."""
    data = _mask(dict(scan))
    findings = data.get("findings") or []
    data["risk"] = data.get("risk") or scan_risk(findings)
    data["chains"] = data["chains"] if data.get("chains") is not None else find_chains(findings)
    return data


# ---------------------------------------------------------------- JSON

def build_json(scan):
    data = prepare(scan)
    return json.dumps({"tool": TOOL_NAME, "schema_version": SCHEMA_VERSION,
                       "generated_at": _now(), "scan": data}, indent=2, sort_keys=False)


# ---------------------------------------------------------------- HTML

CSS = """
body{font-family:Arial,Helvetica,sans-serif;margin:24px auto;max-width:900px;color:#0f172a;line-height:1.45}
h1{margin-bottom:4px} h2{margin-top:28px;border-bottom:1px solid #cbd5e1;padding-bottom:4px}
table{border-collapse:collapse;width:100%;margin:8px 0} td,th{border:1px solid #cbd5e1;padding:5px 8px;text-align:left;vertical-align:top;font-size:14px}
th{background:#e2e8f0} .k{background:#f1f5f9;width:160px}
.f{border:1px solid #cbd5e1;border-radius:6px;padding:10px 14px;margin:12px 0;background:#f8fafc}
.sev{display:inline-block;color:#fff;border-radius:4px;padding:1px 8px;font-size:13px;margin-right:6px}
pre{background:#f1f5f9;padding:8px;overflow-x:auto;white-space:pre-wrap;word-break:break-word;font-size:12px}
.small{font-size:12px;color:#475569}.warn{background:#fef3c7;border:1px solid #f59e0b;padding:8px;border-radius:4px}
"""


def _e(value):
    return escape(str(value if value is not None else ""), quote=True)


def _tag_text(f):
    tags = f.get("tags") or {}
    parts = []
    owasp = tags.get("owasp_api") or tags.get("owasp_top10")
    if owasp:
        parts.append("OWASP " + str(owasp))
    if tags.get("cwe"):
        parts.append(", ".join(map(str, tags["cwe"])))
    if tags.get("attack"):
        parts.append("ATT&CK " + ", ".join(map(str, tags["attack"])))
    return " | ".join(parts)


def _finding_html(f):
    ev = f.get("evidence") or {}
    req, resp = ev.get("request") or {}, ev.get("response") or {}
    sev = f.get("severity", "Info")
    out = ['<div class="f"><div><span class="sev" style="background:%s">%s</span><b>%s</b> %s</div>'
           % (SEVERITY_BG.get(sev, "#475569"), _e(sev), _e(f.get("id")), _e(f.get("title")))]
    out.append('<div class="small">Category: %s | Endpoint: %s | Status: %s | Confidence: %s | Score: %s</div>'
               % (_e(f.get("category")), _e(f.get("endpoint")), _e(f.get("status")),
                  _e(f.get("confidence")), _e(f.get("score", ""))))
    if _tag_text(f):
        out.append('<div class="small">%s</div>' % _e(_tag_text(f)))
    if f.get("triage_note"):
        out.append('<div class="small">Reviewer note: %s</div>' % _e(f["triage_note"]))
    out.append("<p><b>Impact:</b> %s<br><b>Fix:</b> %s</p>" % (_e(f.get("impact")), _e(f.get("fix"))))
    if req or resp:
        lines = []
        if req:
            lines.append("Request: %s %s" % (req.get("method", ""), req.get("url", "")))
        if resp:
            lines.append("Response status: %s" % resp.get("status", ""))
            if resp.get("body"):
                lines.append("Response body: %s" % resp["body"])
        out.append('<div class="small">Evidence (secrets are masked)</div><pre>%s</pre>' % _e("\n".join(lines)))
    out.append("</div>")
    return "".join(out)


def build_html(scan):
    data = prepare(scan)
    findings = data.get("findings") or []
    open_f = sorted((f for f in findings if f.get("status") not in CLOSED),
                    key=lambda f: SEVERITY_ORDER.index(f["severity"]) if f.get("severity") in SEVERITY_ORDER else 99)
    closed = [f for f in findings if f.get("status") in CLOSED]
    risk = data["risk"]
    rows = [("Target", data.get("scope")), ("Scan ID", data.get("id")), ("Started", data.get("started_at")),
            ("Finished", data.get("finished_at")), ("Status", data.get("state")),
            ("Requests sent", data.get("requests_made", 0)), ("Open findings", len(open_f)),
            ("Risk score", "%.1f / 10 (%s)" % (risk.get("score", 0), risk.get("band", "None")))]
    parts = ['<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">',
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">',
             "<title>API-Gapwolf report</title><style>%s</style></head><body>" % CSS,
             "<h1>API-Gapwolf Security Report</h1><div class=\"small\">Generated %s</div>" % _e(_now()),
             "<h2>Summary</h2><table>"]
    parts += ["<tr><td class=\"k\">%s</td><td>%s</td></tr>" % (_e(k), _e(v)) for k, v in rows]
    parts.append("</table>")
    results = data.get("results") or []
    if results and data.get("requests_made", 0) == 0:
        parts.append('<p class="warn">WARNING: no requests were sent, so nothing was tested.</p>')
    parts.append('<p class="small">Findings marked suspected or manual review need a person to confirm '
                 "them. A scan without a finding does not prove the API is safe.</p>")
    parts.append("<h2>Check results</h2><table><tr><th>Check</th><th>Result</th><th>Details</th></tr>")
    for r in results:
        parts.append("<tr><td>%s</td><td>%s</td><td>%s</td></tr>"
                     % (_e(r.get("name") or r.get("check_id")), _e(r.get("outcome")), _e(r.get("message"))))
    parts.append("</table>")
    if data["chains"]:
        parts.append("<h2>Attack chains (%d)</h2><p class=\"small\">Hints from fixed rules, not proof.</p>"
                     % len(data["chains"]))
        for c in data["chains"]:
            steps = "".join("<li>%s: %s</li>" % (_e(s.get("step")), _e(", ".join(s.get("findings") or [])))
                            for s in c.get("steps") or [])
            parts.append('<div class="f"><b>%s - %s</b><br>%s<ol>%s</ol></div>'
                         % (_e(c.get("severity")), _e(c.get("title")), _e(c.get("impact")), steps))
    parts.append("<h2>Findings (%d)</h2>" % len(open_f))
    parts += [_finding_html(f) for f in open_f] or ["<p>No findings were recorded for this scan.</p>"]
    if closed:
        parts.append("<h2>Reviewed and closed (%d)</h2><table><tr><th>Finding</th><th>Status</th><th>Reason</th></tr>"
                     % len(closed))
        parts += ["<tr><td>%s %s</td><td>%s</td><td>%s</td></tr>"
                  % (_e(f.get("id")), _e(f.get("title")), _e(f.get("status")), _e(f.get("triage_note")))
                  for f in closed]
        parts.append("</table>")
    parts.append("</body></html>")
    return "".join(parts)


# ---------------------------------------------------------------- SARIF

def _rule_tags(tags):
    out = []
    for key in ("owasp_api", "owasp_top10"):
        if (tags or {}).get(key):
            out.append("external/owasp/" + str(tags[key]).lower())
    out += ["external/cwe/" + str(c).lower() for c in (tags or {}).get("cwe", [])]
    out += ["external/mitre-attack/" + str(a).lower() for a in (tags or {}).get("attack", [])]
    return out


def _invocation(data):
    inv = {"executionSuccessful": data.get("state") == "Completed"}
    if data.get("started_at"):
        inv["startTimeUtc"] = data["started_at"]
    if data.get("finished_at"):
        inv["endTimeUtc"] = data["finished_at"]
    return inv


def build_sarif(scan):
    """SARIF 2.1.0. Fixed findings are left out; false positives are kept as suppressed."""
    data = prepare(scan)
    names = {r.get("check_id"): r.get("name") for r in data.get("results") or []}
    findings = [f for f in data.get("findings") or [] if f.get("status") != "fixed"]
    rules, index = [], {}
    for f in findings:
        rid = f.get("check_id") or "unknown"
        if rid not in index:
            index[rid] = len(rules)
            rules.append({"id": rid, "name": rid, "shortDescription": {"text": str(names.get(rid) or f.get("category", rid))},
                          "properties": {"tags": _rule_tags(f.get("tags")), "security-severity": "0.0"}})
        top = max(float(rules[index[rid]]["properties"]["security-severity"]), float(f.get("score") or 0))
        rules[index[rid]]["properties"]["security-severity"] = "%.1f" % top
    results = []
    for f in findings:
        rid = f.get("check_id") or "unknown"
        item = {
            "ruleId": rid, "ruleIndex": index[rid],
            "level": SARIF_LEVEL.get(f.get("severity"), "note"),
            "message": {"text": "%s. Impact: %s Fix: %s" % (f.get("title", ""), f.get("impact", ""), f.get("fix", ""))},
            "locations": [{"logicalLocations": [{
                "name": str(f.get("endpoint", "")), "kind": "resource",
                "fullyQualifiedName": "%s %s" % (data.get("scope", ""), f.get("endpoint", ""))}]}],
            "partialFingerprints": {"gapwolfFingerprint/v1": str(f.get("fingerprint") or "")},
            "properties": {"findingId": f.get("id", ""), "severity": f.get("severity", ""),
                           "confidence": f.get("confidence", ""), "status": f.get("status", ""),
                           "score": f.get("score", 0), "category": f.get("category", "")},
        }
        if f.get("status") == "false positive":
            item["suppressions"] = [{"kind": "external", "status": "accepted",
                                     "justification": str(f.get("triage_note", ""))[:300]}]
        results.append(item)
    return json.dumps({
        "$schema": SARIF_SCHEMA, "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": TOOL_NAME, "rules": rules}},
            "invocations": [_invocation(data)],
            "results": results,
            "properties": {"scope": data.get("scope", ""), "scanId": data.get("id", ""),
                           "risk": data["risk"]},
        }],
    }, indent=2)
