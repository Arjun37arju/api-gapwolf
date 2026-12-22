"""Download a saved scan as JSON, HTML, SARIF or PDF. Sends no requests."""
from fastapi import APIRouter, HTTPException
from fastapi.responses import FileResponse, Response

from app.api.scans import _find_scan
from app.core.audit import audit
from app.core.settings import settings
from app.reports.exporters import build_html, build_json, build_sarif, prepare
from app.reports.pdf_report import build_report

router = APIRouter(tags=["exports"])

FORMATS = {
    "json": (build_json, "application/json", "json"),
    "html": (build_html, "text/html; charset=utf-8", "html"),
    "sarif": (build_sarif, "application/sarif+json", "sarif"),
}


@router.get("/scans/{scan_id}/export/{fmt}")
def export_scan(scan_id: str, fmt: str, download: bool = False):
    fmt = fmt.lower()
    if fmt != "pdf" and fmt not in FORMATS:
        raise HTTPException(status_code=400, detail="format must be json, html, sarif or pdf")
    data = _find_scan(scan_id)
    if data.get("state") in ("Running", "Queued"):
        raise HTTPException(status_code=409, detail="Scan is not finished yet")
    audit("report_exported", scan_id=scan_id, format=fmt)
    if fmt == "pdf":
        path = build_report(prepare(data), settings.reports_dir)
        return FileResponse(path, media_type="application/pdf", filename=path.name,
                            content_disposition_type="attachment" if download else "inline")
    build, media, ext = FORMATS[fmt]
    headers = {"Content-Disposition": '%s; filename="api-gapwolf-%s.%s"' % (
        "attachment" if download else "inline", "".join(c for c in scan_id if c.isalnum()), ext),
        "X-Content-Type-Options": "nosniff"}
    if fmt == "html":
        headers["Content-Security-Policy"] = "default-src 'none'; style-src 'unsafe-inline'"
    return Response(content=build(data), media_type=media, headers=headers)
