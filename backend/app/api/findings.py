"""Triage, risk and attack chains for a saved scan. Sends no requests."""
from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

from app.api.scans import _find_scan
from app.core.audit import audit
from app.database.db import ALLOWED_STATUS, set_finding_status
from app.scanner.chains import find_chains
from app.scanner.scoring import CLOSED

router = APIRouter(tags=["findings"])


class TriageRequest(BaseModel):
    status: str
    note: str = ""


def _finished(scan_id):
    data = _find_scan(scan_id)
    if data.get("state") in ("Running", "Queued"):
        raise HTTPException(status_code=409, detail="Scan is not finished yet")
    return data


@router.patch("/scans/{scan_id}/findings/{code}")
def triage_finding(scan_id: str, code: str, req: TriageRequest):
    """Confirm a finding, mark it a false positive (a reason is needed) or fixed."""
    _finished(scan_id)
    try:
        result = set_finding_status(scan_id, code, req.status, req.note)
    except ValueError as e:
        raise HTTPException(status_code=400, detail=str(e))
    except KeyError:
        raise HTTPException(status_code=404,
                            detail="Finding not found (the scan may not be saved yet)")
    audit("finding_triaged", scan_id=scan_id, code=code, status=result["status"])
    return result


@router.get("/scans/{scan_id}/chains")
def scan_chains(scan_id: str):
    data = _finished(scan_id)
    return {"scan_id": scan_id, "chains": find_chains(data.get("findings", []))}


@router.get("/scans/{scan_id}/risk")
def scan_risk_summary(scan_id: str):
    data = _finished(scan_id)
    open_findings = [f for f in data.get("findings", []) if f.get("status") not in CLOSED]
    by_owasp = {}
    for f in open_findings:
        tag = (f.get("tags") or {}).get("owasp_api") or (f.get("tags") or {}).get("owasp_top10") or "untagged"
        by_owasp[tag] = by_owasp.get(tag, 0) + 1
    return {"scan_id": scan_id, "risk": data.get("risk"), "by_owasp": dict(sorted(by_owasp.items())),
            "allowed_statuses": list(ALLOWED_STATUS)}
