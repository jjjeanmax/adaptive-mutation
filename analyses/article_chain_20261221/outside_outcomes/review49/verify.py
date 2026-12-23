"""Recompute the four archived GitHub cutoffs locally. No network access."""
import json
import re
from datetime import datetime
from pathlib import Path


def load():
    return json.loads(Path(__file__).with_name("timeline.json").read_text(encoding="utf-8"))


def utc(value):
    return datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")


def compare(data):
    if (data["repository_id"], data["workflow_id"], data["event"]) != (
        1424144324, 403418438, "pull_request"
    ):
        raise ValueError("unexpected source")
    pulls = {}
    for number, sha, opened, merged, reviews in data["pulls"]:
        if sha in pulls or not re.fullmatch("[0-9a-f]{40}", sha):
            raise ValueError("ambiguous or malformed revision")
        if utc(opened) >= utc(merged) or reviews != 0:
            raise ValueError("inconsistent pull request")
        pulls[sha] = number, utc(opened), utc(merged)
    if sorted(row[0] for row in pulls.values()) != [51, 52, 53, 54]:
        raise ValueError("wrong set of pulls")

    runs = {}
    for rid, sha, started, updated, state in data["runs"]:
        if rid in runs or sha not in pulls or state != "failure":
            raise ValueError("unexpected or duplicated run")
        if not pulls[sha][1] <= utc(started) <= utc(updated):
            raise ValueError("inconsistent run times")
        runs[rid] = sha, utc(updated)
    if len(runs) != 11:
        raise ValueError("incomplete sample")

    result = []
    for sha, (number, opened, cutoff) in sorted(pulls.items(), key=lambda item: item[1][0]):
        # Compare an archive-wide time-only lookup with one restricted by SHA.
        eligible = [(t, rid) for rid, (_, t) in runs.items() if opened <= t < cutoff]
        own = [(t, rid) for t, rid in eligible if runs[rid][0] == sha]
        after = [t for key, t in runs.values() if key == sha and t >= cutoff]
        if not own:
            raise ValueError("missing prior result for archived revision")
        if len({t for t, _ in eligible}) != len(eligible):
            raise ValueError("ambiguous timestamp in sample")
        timestamp, selected = max(own)
        time_only = max(eligible)[1]
        result.append({
            "pull": number,
            "prior": len(own),
            "selected": selected,
            "lead_s": int((cutoff - timestamp).total_seconds()),
            "time_only_pull": pulls[runs[time_only][0]][0],
            "excluded_offsets_s": sorted(int((t - cutoff).total_seconds()) for t in after),
        })
    return result


if __name__ == "__main__":
    print(json.dumps(compare(load()), indent=2))
