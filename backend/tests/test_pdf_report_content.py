from app.reports import pdf_report
from app.reports.pdf_report import _tag_line, build_report


def texts(story):
    out = []
    for item in story:
        for attr in ("text",):
            if hasattr(item, attr):
                out.append(item.text)
        if hasattr(item, "_content"):                    # KeepTogether
            out += texts(item._content)
        if hasattr(item, "_cellvalues"):                 # Table
            for row in item._cellvalues:
                for cell in row:
                    out += texts([cell]) if hasattr(cell, "text") else []
    return out


def capture(monkeypatch, tmp_path, scan):
    box = {}

    def fake_build(self, story, **kw):
        box["story"] = story
    monkeypatch.setattr(pdf_report.SimpleDocTemplate, "build", fake_build)
    build_report(scan, tmp_path)
    return " || ".join(texts(box["story"]))


def fnd(code, check_id, status="suspected", **kw):
    f = {"id": code, "check_id": check_id, "title": "T " + code, "category": "A", "endpoint": "GET /a",
         "severity": "High", "confidence": "High", "status": status, "impact": "i", "fix": "f", "score": 6.8,
         "tags": {"owasp_api": "API1:2023", "cwe": ["CWE-639"], "attack": ["T1190"]}, "evidence": {}}
    f.update(kw)
    return f


def test_tag_line():
    assert _tag_line(fnd("a", "B1")) == "OWASP API1:2023   |   CWE-639   |   ATT&CK T1190"
    assert _tag_line({}) == "" and _tag_line({"tags": {"owasp_top10": "A03:2021"}}) == "OWASP A03:2021"


def test_pdf_story_has_risk_tags_chains_and_closed_section(monkeypatch, tmp_path):
    scan = {"id": "s1", "state": "Completed", "scope": "x:1", "requests_made": 3, "results": [],
            "findings": [fnd("API-001", "jwt_alg_none"), fnd("API-002", "bfla_matrix"),
                         fnd("API-003", "B2", status="false positive", triage_note="lab only")]}
    text = capture(monkeypatch, tmp_path, scan)
    assert "Risk score" in text and "Attack chains (1)" in text
    assert "Findings (2)" in text and "Reviewed and closed (1)" in text and "lab only" in text
    assert "OWASP API1:2023" in text and "Score: 6.8" in text


def test_pdf_open_findings_count_excludes_closed(monkeypatch, tmp_path):
    scan = {"id": "s1", "state": "Completed", "scope": "x:1", "requests_made": 3, "results": [],
            "findings": [fnd("API-001", "B1", status="fixed")]}
    text = capture(monkeypatch, tmp_path, scan)
    assert "Findings (0)" in text and "No findings were recorded" in text


def test_pdf_still_builds_for_old_findings_without_tags_or_scores(tmp_path):
    scan = {"id": "old", "state": "Completed", "scope": "x:1", "requests_made": 1, "results": [],
            "findings": [{"id": "API-001", "title": "t", "category": "c", "endpoint": "GET /x",
                          "severity": "High", "confidence": "High", "status": "suspected",
                          "impact": "i", "fix": "f", "evidence": {}}]}
    assert build_report(scan, tmp_path).read_bytes().startswith(b"%PDF")


def test_pdf_escapes_markup_in_fields(tmp_path):
    scan = {"id": "x", "findings": [fnd("API-001", "B1", title="<b>bold</b> & <i>x", triage_note="<u>n")],
            "results": []}
    assert build_report(scan, tmp_path).exists()


def test_pdf_shows_the_reviewer_note_on_an_open_finding(monkeypatch, tmp_path):
    scan = {"id": "s1", "findings": [fnd("API-001", "B1", status="confirmed", triage_note="reproduced by hand")],
            "results": []}
    assert "Reviewer note: reproduced by hand" in capture(monkeypatch, tmp_path, scan)
