"""Count paired decision receipts from the 144 episodes on b27419b."""
from collections import Counter
import hashlib
from io import BytesIO
import json
from pathlib import Path
import sys
import zipfile

PIN = "94cf1ceb8682e9b0f6ba75c60fd35ffef3ea0d1bc2ded54ff009eee7abccb01a"
CURRENT = {"unrelated_task_finished", "unchanged"}
STALE = {"candidate_forecast_revoked", "budget_spent", "relevant_task_finished",
         "temporal_competitor_eligibility_changes"}


def recount(path):
    raw = Path(path).read_bytes()
    if hashlib.sha256(raw).hexdigest() != PIN:
        raise ValueError("unexpected series archive")
    rows = Counter()
    cells = set()
    with zipfile.ZipFile(BytesIO(raw)) as z:
        hashes = json.loads(z.read('SHA256.json'))
        for name in z.namelist():
            if not name.startswith("article5_primary_01/episode-"):
                continue
            data = z.read(name)
            if hashlib.sha256(data).hexdigest() != hashes[name]:
                raise ValueError("unexpected episode")
            a = json.loads(data)
            condition, protocol, block = a["condition"], a["protocol"], a["block"]
            key = (condition, protocol, block)
            if key in cells or not a["technical_complete"]:
                raise ValueError("duplicate or incomplete")
            cells.add(key)
            receipt = a["receipt"]
            if (receipt["applied_ns"] is not None, receipt["status"]) not in (
                    (False, "rejected"), (True, "applied_pending_observation")):
                raise ValueError("inconsistent receipt")
            group = 'current' if condition in CURRENT else 'stale'
            rows[(protocol, group, receipt["status"])] += 1
    blocks = {b for _, _, b in cells}
    if len(blocks) != 12 or cells != {(c, p, b) for c in CURRENT | STALE for b in blocks
                                       for p in ("atomic_revalidation", "precheck_control")}:
        raise ValueError("unpaired design")
    return {"series_sha256": PIN, "episodes": len(cells),
            "receipt_counts": {"/".join(k): v for k,v in sorted(rows.items())}}


if __name__ == "__main__":
    print(json.dumps(recount(sys.argv[1]), indent=2))
