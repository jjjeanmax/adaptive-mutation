"""Offline bounds for two event roles in a pinned, anonymised AWS sample."""
import argparse
from collections import Counter, defaultdict
import gzip
import hashlib
from io import BytesIO
import json
from math import sqrt
from pathlib import Path
from urllib.request import urlopen


URL = ("https://raw.githubusercontent.com/ThreatDefence/agentic-attack-detections/"
       "2200180bcb1874b16d3c5dfe8f8a11c09fb43d5d/lab/datasets/"
       "aws-stolen-credentials-intrusion/cloudtrail.jsonl.gz")
SHA256 = "85eb15bff18c0c3b22288f11186c24d6c0a62464f3619f228eb447cb187c42c2"
SIZE = 235617
ROLES = ("attacker", "staff")
COUNTS = dict(attacker=3765, staff=891, aws_service=243, responder=45, attacker_resource=6)
MODES = ("operation", "operation_error_flag", "operation_error_code")
GROUPS = ("attacker_only", "staff_only", "attacker_majority", "staff_majority", "tie")
HERE = Path(__file__).parent


def require(condition, reason):
    if not condition:
        raise ValueError(reason)


def group(a, s):
    if not s:
        return "attacker_only"
    if not a:
        return "staff_only"
    if a == s:
        return "tie"
    return "attacker_majority" if a > s else "staff_majority"


def project(rows):
    """No keys, error codes, identifiers or event content leave the projection."""
    labels = Counter()
    flagged = Counter()
    bins = {m: defaultdict(Counter) for m in MODES}
    for row in rows:
        role = row.get("label")
        require(role in COUNTS, "unrecognised role")
        labels[role] += 1
        if role not in ROLES:
            continue
        key = (row.get("eventSource"), row.get("eventName"))
        require(all(isinstance(x, str) and x for x in key), "missing operation field")
        code = row.get("errorCode")
        if "errorCode" in row:
            require(isinstance(code, str) and code, "ambiguous error flag")
            flagged[role] += 1
        elif row.get("errorMessage"):
            raise ValueError("unclassified error")
        for mode, suffix in zip(MODES, [(), (code is not None,), (code,)]):
            bins[mode][key + suffix][role] += 1
    summary = {}
    for mode, bucket in bins.items():
        # Within each category the same role is in the minority in every cell.
        groups = {name: [0, 0, 0] for name in GROUPS}
        for counts in bucket.values():
            a, s = (counts[k] for k in ROLES)
            entry = groups[group(a, s)]
            entry[0] += 1
            entry[1] += a
            entry[2] += s
        summary[mode] = groups
    return dict(labels=dict(labels), with_error={k: flagged[k] for k in ROLES}, groups=summary)


def online():
    with urlopen(URL, timeout=30) as response:
        wire = response.read(SIZE + 1)
    require(len(wire) == SIZE and hashlib.sha256(wire).hexdigest() == SHA256, "archive mismatch")
    with gzip.GzipFile(fileobj=BytesIO(wire)) as data:
        return project(json.loads(line) for line in data)


def bounds(summary):
    require(set(summary) == set(GROUPS), "missing group")
    result = Counter()
    for name, row in summary.items():
        n, a, s = row
        require(all(type(x) is int and x >= 0 for x in row), "invalid count")
        if not n:
            require(a == s == 0, "rows without cells")
            continue
        require(group(a, s) == name and max(a, s) >= n, "invalid majority")
        if a and s:
            require(min(a, s) >= n and (a == s or abs(a - s) >= n), "invalid overlap")
            result.update(shared_cells=n, shared_attacker=a, shared_staff=s)
        result.update(cells=n, attacker=a, staff=s, min_errors=min(a, s))
    return {k: result[k] for k in ("cells", "shared_cells", "shared_attacker", "shared_staff",
                                  "attacker", "staff", "min_errors")}


def audit(data):
    require(data["labels"] == COUNTS, "label counts changed")
    require(set(data["groups"]) == set(MODES), "feature sets changed")
    require(set(data["with_error"]) == set(ROLES), "error marginals")
    a, s = (COUNTS[k] for k in ROLES)
    x, y = (data["with_error"][k] for k in ROLES)
    require(type(x) is int and type(y) is int and 0 <= x <= a and 0 <= y <= s
            and 0 < x + y < a + s, "invalid error counts")
    den2 = a * s * (x + y) * (a + s - x - y)
    result = dict(with_error=data["with_error"], phi=(x*s-y*a) / sqrt(den2))
    prev = None
    for mode in MODES:
        curr = bounds(data["groups"][mode])
        require((curr["attacker"], curr["staff"]) == (a, s), "event total mismatch")
        if prev is not None:
            require(curr["cells"] >= prev["cells"] and all(
                curr[k] <= prev[k] for k in ("shared_attacker", "shared_staff", "min_errors")),
                "invalid refinement")
        result[mode] = prev = curr
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--online", action="store_true", help="compare pinned input with aggregate snapshot")
    args = parser.parse_args()
    saved = json.loads((HERE / "aggregates.json").read_text(encoding="utf-8"))
    if args.online:
        require(online() == saved, "public aggregation changed")
    print(json.dumps(audit(saved), indent=2))


if __name__ == "__main__":
    main()
