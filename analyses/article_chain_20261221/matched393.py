"""Additional same-workflow control after inspecting incident393.json."""
import json
from pathlib import Path
import sys
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
from incident393 import BEX, absent, get, minimal, pull_index, require, stamp


def features(rows, event):
    past = [v for v in rows if stamp(v["created_at"]) < stamp(event["created_at"])]
    def key(r, column):
        if column == "actor":
            return (r.get("actor") or {}).get("id")
        return r.get(column)

    def novelty(*cols):
        cur = tuple(key(event, c) for c in cols)
        if not past or not all(cur):
            return None
        missing = False
        for older in past:
            item = tuple(key(older, c) for c in cols)
            if item == cur:
                return False
            missing |= not all(item)
        return None if missing else True

    off_mode = None
    if past and all(v.get("head_branch") for v in [event, *past]):
        from collections import Counter
        branches = Counter(p["head_branch"] for p in past)
        off_mode = branches[event["head_branch"]] < max(branches.values())
    a = minimal(BEX[0], event)
    flag, reason = absent(BEX[0], a, *pull_index(BEX[0], a["head_sha"]))
    return {"prior_n": len(past), "off_mode": off_mode, "new_actor": novelty("actor"),
            "new_pair": novelty("actor", "head_branch"), "new_revision": novelty("head_sha"),
            "missing_merge": flag, "merge_observation": reason}


def one(i):
    repo = BEX[0]
    event, error = get(repo, f"actions/runs/{i}")
    if error:
        return {"error": error, "site": "registration"}
    require(i == event["id"] and event["created_at"][:10] == "2026-12-15", "card")
    flow, kind = event["workflow_id"], event["event"]
    require(type(flow) == int and kind in ("push", "workflow_dispatch"), "kind")
    path = (f"actions/workflows/{flow}/runs?event={kind}"
            "&created=2026-11-15..2026-12-14&per_page=100")
    batch, error = get(repo, path)
    if error:
        return {"error": error, "site": "history"}
    rows = batch["workflow_runs"]
    require(len({v["id"] for v in rows}) == len(rows) <= 100, "registration duplicate")
    require(all(v["workflow_id"] == flow and v["event"] == kind and
                "2026-11-15" <= v["created_at"][:10] <= "2026-12-14" for v in rows), "history")
    rows.sort(key=lambda v: (v["created_at"], v["id"]), reverse=True)
    return dict(history_total=batch["total_count"], kind=kind, reported=features(rows, event),
                background=features(rows, rows[0]) if rows else None)


if __name__ == "__main__":
    print(json.dumps([one(i) for i in BEX[2]["early"]], indent=2, sort_keys=True))
