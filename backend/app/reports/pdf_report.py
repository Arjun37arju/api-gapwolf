from datetime import datetime, timezone
from pathlib import Path
from xml.sax.saxutils import escape

from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import (
    KeepTogether, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle,
)

from app.scanner.chains import find_chains
from app.scanner.scoring import CLOSED, scan_risk

SEVERITY_ORDER = ["Critical", "High", "Medium", "Low", "Info"]
SEVERITY_COLOR = {
    "Critical": colors.HexColor("#7f1d1d"),
    "High": colors.HexColor("#b91c1c"),
    "Medium": colors.HexColor("#c2410c"),
    "Low": colors.HexColor("#a16207"),
    "Info": colors.HexColor("#475569"),
}
OUTCOME_COLOR = {
    "Passed": colors.HexColor("#15803d"),
    "Finding": colors.HexColor("#b91c1c"),
    "Error": colors.HexColor("#7f1d1d"),
    "Skipped": colors.HexColor("#64748b"),
    "Needs manual check": colors.HexColor("#a16207"),
}

styles = getSampleStyleSheet()
BODY = ParagraphStyle("body", parent=styles["BodyText"], fontSize=9.5, leading=13)
SMALL = ParagraphStyle("small", parent=BODY, fontSize=8, leading=10)
MONO = ParagraphStyle("mono", parent=BODY, fontName="Courier", fontSize=7.5, leading=9.5)
H1 = ParagraphStyle("h1", parent=styles["Title"], fontSize=22, spaceAfter=6)
H2 = ParagraphStyle("h2", parent=styles["Heading2"], spaceBefore=12, spaceAfter=6)
H3 = ParagraphStyle("h3", parent=styles["Heading3"], fontSize=11, spaceAfter=3)


def _p(text, style=BODY, limit=None):
    text = str(text if text is not None else "")
    if limit and len(text) > limit:
        text = text[:limit] + " ... (shortened)"
    return Paragraph(escape(text), style)


def _footer(canvas, doc):
    canvas.saveState()
    canvas.setFont("Helvetica", 8)
    canvas.setFillColor(colors.grey)
    canvas.drawString(18 * mm, 10 * mm, "API-Gapwolf report - confidential")
    canvas.drawRightString(A4[0] - 18 * mm, 10 * mm, "Page %d" % doc.page)
    canvas.restoreState()


def _count_by(items, key, order):
    counts = {k: 0 for k in order}
    for it in items:
        value = it.get(key)
        if value in counts:
            counts[value] += 1
    return counts


def _tag_line(f):
    """'OWASP API1:2023 | CWE-639 | ATT&CK T1190' from the static tags, or ''."""
    tags = f.get("tags") or {}
    parts = []
    owasp = tags.get("owasp_api") or tags.get("owasp_top10")
    if owasp:
        parts.append("OWASP " + str(owasp))
    if tags.get("cwe"):
        parts.append(", ".join(map(str, tags["cwe"])))
    if tags.get("attack"):
        parts.append("ATT&CK " + ", ".join(map(str, tags["attack"])))
    return "   |   ".join(parts)


def _summary_table(scan, open_findings):
    sev = _count_by(open_findings, "severity", SEVERITY_ORDER)
    risk = scan.get("risk") or scan_risk(scan.get("findings") or [])
    rows = [
        ["Target", scan.get("scope", "")],
        ["Scan ID", scan.get("id", "")],
        ["Started", scan.get("started_at", "")],
        ["Finished", scan.get("finished_at", "")],
        ["Status", scan.get("state", "")],
        ["Requests sent", str(scan.get("requests_made", 0))],
        ["Findings", str(len(open_findings))
         + "  (" + ", ".join("%s %d" % (k, v) for k, v in sev.items() if v) + ")"
         if open_findings else "0"],
        ["Risk score", "%.1f / 10  (%s)" % (risk.get("score", 0), risk.get("band", "None"))],
    ]
    table = Table([[_p(a, SMALL), _p(b, BODY)] for a, b in rows],
                  colWidths=[35 * mm, 135 * mm])
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#f1f5f9")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return table

def _default_message(outcome):
    if outcome == "Finding":
        return "See the findings section."
    if outcome == "Passed":
        return "No problem seen."
    return ""

def _checks_table(scan):
    rows = [[_p("Check", SMALL), _p("Result", SMALL), _p("Details", SMALL)]]
    style = [
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]
    for i, r in enumerate(scan.get("results") or [], start=1):
        outcome = r.get("outcome", "")
        rows.append([
            _p(r.get("name") or r.get("check_id", ""), SMALL),
            _p(outcome, SMALL),
            _p(r.get("message") or _default_message(outcome), SMALL, limit=160),
        ])
        style.append(("TEXTCOLOR", (1, i), (1, i), OUTCOME_COLOR.get(outcome, colors.black)))
    table = Table(rows, colWidths=[62 * mm, 28 * mm, 80 * mm], repeatRows=1)
    table.setStyle(TableStyle(style))
    return table


def _finding_block(f):
    sev = f.get("severity", "Info")
    score = f.get("score")
    head = Table(
        [[_p(f.get("id", ""), H3), _p(sev, H3),
          _p("Confidence: " + str(f.get("confidence", ""))
             + ("   |   Score: %.1f" % score if isinstance(score, (int, float)) else ""), SMALL)]],
        colWidths=[25 * mm, 25 * mm, 120 * mm],
    )
    head.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#f8fafc")),
        ("TEXTCOLOR", (1, 0), (1, 0), SEVERITY_COLOR.get(sev, colors.black)),
        ("BOX", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
    ]))
    ev = f.get("evidence") or {}
    req = ev.get("request") or {}
    resp = ev.get("response") or {}
    evidence_lines = []
    if req:
        evidence_lines.append("Request: %s %s" % (req.get("method", ""), req.get("url", "")))
    if resp:
        evidence_lines.append("Response status: %s" % resp.get("status", ""))
        if resp.get("body"):
            evidence_lines.append("Response body: " + str(resp.get("body")))
    parts = [
        head,
        Spacer(1, 2),
        _p(f.get("title", ""), BODY),
        _p("Category: %s   |   Endpoint: %s   |   Status: %s" % (
            f.get("category", ""), f.get("endpoint", ""), f.get("status", "")), SMALL),
    ]
    if _tag_line(f):
        parts.append(_p(_tag_line(f), SMALL))
    if f.get("triage_note"):
        parts.append(_p("Reviewer note: " + str(f.get("triage_note")), SMALL, limit=300))
    parts += [
        Spacer(1, 3),
        _p("Impact: " + str(f.get("impact", "")), BODY),
        _p("Fix: " + str(f.get("fix", "")), BODY),
    ]
    if evidence_lines:
        parts.append(Spacer(1, 3))
        parts.append(_p("Evidence (secrets are masked)", SMALL))
        for line in evidence_lines:
            parts.append(_p(line, MONO, limit=500))
    parts.append(Spacer(1, 10))
    return KeepTogether(parts)


def _chains_section(chains):
    out = [_p("Attack chains (%d)" % len(chains), H2),
           _p("Findings that are more dangerous together. These are hints from fixed "
              "rules, not proof that an attacker can combine them.", SMALL)]
    for c in chains:
        parts = [_p("%s - %s" % (c.get("severity", ""), c.get("title", "")), H3),
                 _p(c.get("impact", ""), BODY)]
        for i, step in enumerate(c.get("steps") or [], start=1):
            parts.append(_p("%d. %s: %s" % (i, step.get("step", ""),
                                            ", ".join(step.get("findings") or [])), SMALL))
        parts.append(Spacer(1, 6))
        out.append(KeepTogether(parts))
    return out


def _closed_section(closed):
    rows = [[_p("Finding", SMALL), _p("Status", SMALL), _p("Reason", SMALL)]]
    for f in closed:
        rows.append([_p("%s  %s" % (f.get("id", ""), f.get("title", "")), SMALL, limit=120),
                     _p(f.get("status", ""), SMALL),
                     _p(f.get("triage_note", ""), SMALL, limit=160)])
    table = Table(rows, colWidths=[75 * mm, 25 * mm, 70 * mm], repeatRows=1)
    table.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#e2e8f0")),
        ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#cbd5e1")),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
    ]))
    return [_p("Reviewed and closed (%d)" % len(closed), H2),
            _p("False positives and fixed findings are not counted in the risk score.", SMALL),
            table]


def _warning(scan):
    results = scan.get("results") or []
    errors = sum(1 for r in results if r.get("outcome") == "Error")
    if results and scan.get("requests_made", 0) == 0:
        text = "WARNING: no requests were sent, so nothing was tested."
    elif results and errors * 2 >= len(results):
        text = "WARNING: most checks ended in Error, so this report is incomplete."
    else:
        return None
    return _p(text + " See the Details column below.", BODY)

def build_report(scan, out_dir):
    """Build a PDF from a scan dict (same shape as the scan API returns).
    Returns the Path of the new file."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    path = out_dir / ("api-gapwolf-report-" + str(scan.get("id", "scan")) + ".pdf")

    doc = SimpleDocTemplate(
        str(path), pagesize=A4, leftMargin=18 * mm, rightMargin=18 * mm,
        topMargin=18 * mm, bottomMargin=18 * mm, title="API-Gapwolf report",
    )
    all_findings = list(scan.get("findings") or [])
    findings = [f for f in all_findings if f.get("status") not in CLOSED]
    closed = [f for f in all_findings if f.get("status") in CLOSED]
    findings.sort(key=lambda f: SEVERITY_ORDER.index(f.get("severity"))
                  if f.get("severity") in SEVERITY_ORDER else 99)
    chains = scan.get("chains") if scan.get("chains") is not None else find_chains(all_findings)

    story = [
        _p("API-Gapwolf Security Report", H1),
        _p("Generated " + datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC"), SMALL),
        Spacer(1, 8),
        _p("Summary", H2),
        _summary_table(scan, findings),
        *([_warning(scan)] if _warning(scan) else []),
        Spacer(1, 6),
        _p("Findings marked 'suspected' or 'manual review' need a person to confirm "
           "them. A scan without a finding does not prove the API is safe.", SMALL),
        _p("Check results", H2),
        _checks_table(scan),
    ]
    if chains:
        story += _chains_section(chains)
    story.append(_p("Findings (%d)" % len(findings), H2))
    if not findings:
        story.append(_p("No findings were recorded for this scan."))
    for f in findings:
        story.append(_finding_block(f))
    if closed:
        story += _closed_section(closed)

    doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
    return path
