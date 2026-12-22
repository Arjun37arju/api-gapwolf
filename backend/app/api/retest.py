"""Retest a scan and compare two scans of the same target."""
from fastapi import HTTPException
from fastapi import APIRouter
from pydantic import BaseModel

from app.api.scans import ScanRequest, _find_scan, start_scan
from app.core.audit import audit
from app.core.url_validation import TargetError, clean_target_url
from app.database.db import set_finding_status
from app.scanner.scoring import CLOSED
from app.services.compare import compare_scans

router = APIRouter(tags=["retest"])


class CompareRequest(BaseModel):
    old: str
    new: str
    mark_fixed: bool = False   # only resolved findings are set to "fixed", never anything else


def _saved(scan_id):
    data = _find_scan(scan_id)
    if data.get("state") in ("Running", "Queued"):
        raise HTTPException(status_code=409, detail="Scan " + scan_id + " is not finished yet")
    return data


@router.post("/scans/{scan_id}/retest")
async def retest(scan_id: str, req: ScanRequest):
    """Run again ONLY the checks that produced an open finding in scan_id.
    The body is the same as for a new scan (the address, endpoints and logins are not
    stored, so they are given again). The target must match the old scan."""
    old = _saved(scan_id)
    try:
        scope = clean_target_url(req.url)["scope"]
    except TargetError as e:
        raise HTTPException(status_code=400, detail=str(e))
    if scope != old.get("scope"):
        raise HTTPException(status_code=400, detail="The address does not match the target of scan "
                            + scan_id + " (" + str(old.get("scope")) + ")")
    check_ids = []
    for f in old.get("findings") or []:
        cid = f.get("check_id")
        if cid and f.get("status") not in CLOSED and cid not in check_ids:
            check_ids.append(cid)
    if not check_ids:
        raise HTTPException(status_code=400, detail="Scan " + scan_id + " has no open findings to retest "
                            "(older scans do not record which check found what)")
    body = req.model_copy(update={"check_ids": check_ids})
    audit("retest_started", scan_id=scan_id, checks=len(check_ids))
    scan = await start_scan(body)
    return {"retest_of": scan_id, "checks": check_ids, "scan": scan}


@router.post("/compare")
def compare(req: CompareRequest):
    """Compare two finished scans. With mark_fixed, findings that are resolved (their check ran
    again and passed) are set to 'fixed' in the old scan. Nothing else is changed."""
    old, new = _saved(req.old), _saved(req.new)
    result = compare_scans(old, new)
    result["marked_fixed"] = []
    if req.mark_fixed and result["same_target"]:
        for item in result["resolved"]:
            try:
                set_finding_status(req.old, item["id"], "fixed", "retest %s: the check passed" % req.new)
                result["marked_fixed"].append(item["id"])
            except KeyError:
                pass
        audit("findings_marked_fixed", old=req.old, new=req.new, count=len(result["marked_fixed"]))
    return result
