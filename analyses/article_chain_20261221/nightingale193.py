"""Compare calendar days in a local Nightingale export. No network access."""

import argparse
import hashlib
import json
from datetime import date
from pathlib import Path


SHA256 = "201a733063af2a9d7956d0358dadab48f52a8b26de6c43f24e4dec7c7e9a8eb0"


def summarize(rows):
    counts = dict(records=len(rows), inexact_interval=0, missing_detection=0,
                  approximate_detection=0, eligible=0, before=0, same=0, after=0)
    differences = {}
    for row in rows:
        if row["date_certainty"] != "exact":
            counts["inexact_interval"] += 1
            continue
        if not row["company_detection_date"]:
            counts["missing_detection"] += 1
            continue
        if row["company_detection_date_approximate"] is not False:
            counts["approximate_detection"] += 1
            continue
        end = date.fromisoformat(row["incident_end"])
        detected = date.fromisoformat(row["company_detection_date"])
        delta = (detected - end).days
        counts["eligible"] += 1
        counts["before" if delta < 0 else "after" if delta > 0 else "same"] += 1
        differences[row["number"]] = delta
    return {"counts": counts, "calendar_days_by_record": differences}


def audit(path):
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != SHA256:
        raise ValueError("Expected the Nightingale export generated on 2026-12-25 (SHA-256 mismatch)")
    data = json.loads(raw)
    rows = data["incidents"]
    if len(rows) != data["incident_count"] or len({r["number"] for r in rows}) != len(rows):
        raise ValueError("Record count or uniqueness mismatch")
    if any(row.keys() != data["fields"].keys() for row in rows):
        raise ValueError("Records differ from the documented field list")
    return {
        "export_generated": data["export_generated"],
        "fields": len(data["fields"]),
        "all": summarize(rows),
        "third_party_yes": summarize([r for r in rows if r["third_party_affected"] == "Yes"]),
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("snapshot", type=Path)
    print(json.dumps(audit(parser.parse_args().snapshot), sort_keys=True, indent=2))
