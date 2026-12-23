"""Audit aggregate bounds in Claude's a303e41 CSV. No implementation import."""
from collections import Counter, defaultdict
from csv import DictReader
from decimal import Decimal
from hashlib import sha256
from pathlib import Path
import json
import sys

PIN = "ecb930b43d5dabff76ac6da84fec0951dbbeb29333e3a31bbf08af96b6a1754e"


def recount(path):
    raw = Path(path).read_bytes().replace(b"\r\n", b"\n")
    if sha256(raw).hexdigest() != PIN:
        raise ValueError("unexpected windows table")
    rows = DictReader(raw.decode("utf-8").splitlines())
    counts = defaultdict(Counter)
    seen = set()
    for row in rows:
        stage = row['stage']
        if stage not in ('qualification', 'evaluation'):
            if stage not in ('pilot', 'calibration') or row['U1']:
                raise ValueError("unexpected partition")
            continue
        key = (row["series"], row["seq"])
        if key in seen:
            raise ValueError("repeated window")
        seen.add(key)
        x, u, b = ([Decimal(row[k+str(i)]) for i in range(1,5)] for k in ('X','U','b'))
        inside = all(v <= w for v, w in zip(x, u))
        limit = all(v <= w for v, w in zip(x, b))
        # Attribute an excess after the decision only when a new error occurred
        # or one of the other three measurements actually exceeded its limit.
        after = x[0] <= max(0, b[0]) and all(v <= w for v, w in zip(x[1:], b[1:]))
        groups = [stage]
        if stage == 'evaluation':
            groups.append(stage+'/'+row['policy'])
        for group in groups:
            c = counts[group]
            c['windows'] += 1
            c['all_four_within_forecast'] += inside
            c['limit_breached'] += not limit
            c['limit_breached_within_forecast'] += inside and not limit
            c['new_breach'] += not after
            c['new_breach_within_forecast'] += inside and not after
            c['breach_already_present_without_new_excess'] += after and not limit
            c['above_forecast_without_new_breach'] += not inside and after
    return dict(source_sha256=PIN, groups=counts)


if __name__ == '__main__':
    print(json.dumps(recount(sys.argv[1]), sort_keys=True, indent=2))
