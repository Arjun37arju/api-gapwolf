"""Command line scanner: python -m app.cli URL --i-have-permission

Exit code: 0 passed, 1 a finding at or above --fail-on, 2 error or unfinished scan.
Bearer tokens come from GAPWOLF_TOKEN_A, GAPWOLF_TOKEN_B and GAPWOLF_TOKEN_ADMIN.
"""
import argparse
import asyncio
import json
import os
import sys
from pathlib import Path

from fastapi import HTTPException

from app.api.scans import _lab_accounts, _user_accounts, registry
from app.core.url_validation import TargetError, clean_target_url
from app.reports.exporters import build_html, build_json, build_sarif
from app.services.ai_helper import explain
from app.services.openapi_import import OpenAPIError, parse_openapi
from app.services.scan_manager import ScanManager

LEVELS = ["info", "low", "medium", "high", "critical"]
BUILDERS = {"json": build_json, "html": build_html, "sarif": build_sarif}


def exit_code(data, fail_on):
    if data.get("state") != "Completed":
        return 2
    bad = [f for f in data.get("findings") or []
           if f.get("status") not in ("false positive", "fixed")
           and LEVELS.index(str(f.get("severity", "info")).lower()) >= LEVELS.index(fail_on)]
    return 1 if bad else 0


def merge_endpoints(spec, extra):
    """Entries from the extra list come first and replace spec entries with the same method and path."""
    key = lambda e: (str(e.get("method", "GET")).upper(), e.get("path"))
    merged = {key(e): e for e in extra}  # listed first: checks look at the first few endpoints
    for e in spec:
        merged.setdefault(key(e), e)
    return list(merged.values())


async def run_scan(target, accounts, check_ids):
    manager = ScanManager(registry)
    scan = manager.create(target, True, check_ids, accounts=accounts)
    manager.start(scan.id)
    await manager.wait(scan.id)
    return scan.to_dict()


def main(argv=None):
    p = argparse.ArgumentParser(prog="api-gapwolf")
    p.add_argument("url")
    p.add_argument("--i-have-permission", action="store_true")
    p.add_argument("--endpoints", help="JSON file holding a list of endpoints")
    p.add_argument("--spec", help="OpenAPI JSON or YAML file")
    p.add_argument("--checks", help="comma separated check ids")
    p.add_argument("--fail-on", choices=LEVELS, default="high")
    p.add_argument("--format", choices=BUILDERS, default="json")
    p.add_argument("--out", help="write the report to this file")
    p.add_argument("--lab-accounts", action="store_true")
    p.add_argument("--verbose", action="store_true", help="print every check outcome")
    p.add_argument("--explain", action="store_true", help="local AI notes (GAPWOLF_AI=true)")
    a = p.parse_args(argv)
    if not a.i_have_permission:
        print("Refused: add --i-have-permission if you may test this target.", file=sys.stderr)
        return 2
    try:
        target = clean_target_url(a.url)
        spec = parse_openapi(Path(a.spec).name, Path(a.spec).read_bytes())["endpoints"] if a.spec else []
        extra = json.loads(Path(a.endpoints).read_text("utf-8-sig")) if a.endpoints else []
        if spec or extra:
            target["endpoints"] = merge_endpoints(spec, extra)[:500]
        auth = {name: {"type": "bearer", "token": os.environ[env]}
                for name, env in (("user_a", "GAPWOLF_TOKEN_A"), ("user_b", "GAPWOLF_TOKEN_B"),
                                  ("admin", "GAPWOLF_TOKEN_ADMIN"))
                if os.getenv(env)}
        accounts = _lab_accounts(target) if a.lab_accounts else _user_accounts(auth)
        check_ids = a.checks.split(",") if a.checks else list(registry)
        data = asyncio.run(run_scan(target, accounts, check_ids))
        if a.out:
            Path(a.out).write_text(BUILDERS[a.format](data), "utf-8")
    except (TargetError, OpenAPIError, HTTPException, ValueError, OSError) as e:
        print("Error: %s" % getattr(e, "detail", e), file=sys.stderr)
        return 2
    print("state: %s | findings: %d" % (data["state"], len(data.get("findings") or [])))
    if a.verbose:
        for r in data.get("results") or []:
            print("  %-24s %-9s %s" % (r["check_id"], r["outcome"], r["message"]))
    for f in data.get("findings") or []:
        print("%-8s %-30s %s" % (f.get("severity"), f.get("endpoint"), f.get("title")))
        if a.explain and (note := explain(f)):
            print("         AI note (verify it): " + note)
    return exit_code(data, a.fail_on)


if __name__ == "__main__":
    sys.exit(main())
