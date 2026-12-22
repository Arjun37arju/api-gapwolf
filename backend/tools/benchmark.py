"""Compare a scan with an answer key: python -m tools.benchmark key.json scan.json

scan.json is made by: python -m app.cli ... --format json --out scan.json
An "unmatched" finding is not automatically false: check each one by hand.
"""
import json
import sys
from pathlib import Path


def score(key, findings):
    live = [f for f in findings if f.get("status") not in ("false positive", "fixed")]
    used, rows = set(), []
    for item in key:
        hits = [i for i, f in enumerate(live)
                if f.get("check_id") in item["checks"] and item["endpoint"] in f.get("endpoint", "")]
        used.update(hits)
        rows.append((item["id"], item["name"], bool(hits)))
    return rows, [f for i, f in enumerate(live) if i not in used]


def main(key_path, scan_path):
    key = json.loads(Path(key_path).read_text("utf-8-sig"))
    data = json.loads(Path(scan_path).read_text("utf-8-sig"))
    rows, extra = score(key, data["scan"].get("findings") or [])
    print("| ID | Planted weakness | Result |\n|---|---|---|")
    for wid, name, found in rows:
        print("| %s | %s | %s |" % (wid, name, "Found" if found else "Missed"))
    print("\nFound %d of %d. Unmatched findings to check by hand: %d"
          % (sum(r[2] for r in rows), len(rows), len(extra)))
    for f in extra:
        print("- %s: %s" % (f.get("endpoint"), f.get("title")))


if __name__ == "__main__":
    main(*sys.argv[1:3])
