"""Post hoc order sensitivity and missing responses per cell. Do not recollect."""
from collections import Counter
import json
from pathlib import Path
import sys
from statistics import median

sys.path.insert(0, str(Path(__file__).resolve().parent))
import live325t as live

PIN = '526a7b344a6f7380892ae2a64213e67700543d4cdbde20227a1865ce140a33bf'
BOOK = '9e3f70b7e50ec8955799d3dfeb6fbc13d1dd4ce9501415e9208761123d4185fe'
SCORES = live.HERE / 'scores325t.json'


def audit():
    live.check(live.digest(live.DEST) == PIN and live.digest(SCORES) == BOOK)
    _, tables = live.load()
    summary = json.loads(SCORES.read_bytes())
    gaps = {0: [], 1: []}
    for (i, mode), ref in tables['python'].items():
        candidate = tables['local'][i, mode]
        for j, (left, right) in enumerate(zip(ref, candidate, strict=True), 1):
            live.check(left[:4] == right[:4] and left[11:] == right[11:])
            # Zero = reference calculated first. end times relative to own start.
            gaps[(j+i+live.MODES.index(mode)) % 2].append(right[8]-left[8])
    print('first, n, median paired delta ns (local minus reference), faster, same, slower')
    for k, values in gaps.items():
        print(live.NAMES[k], len(values), median(values), sum(v < 0 for v in values),
              values.count(0), sum(v > 0 for v in values))
    live.check(sum(map(len, gaps.values())) == 113239)
    for arm, rec in summary['arms'].items():
        for key in ('primary/upper', 'primary/strict', 'primary/common', 'ordered/common'):
            counts = rec['passes'][key]
            bad = counts['violations']
            missing = Counter()
            for _, _, q, hits, n, excludes in bad:
                live.check(20*excludes <= n and 5*hits < 4*n)
                missing[q] += (4*n+4)//5 - hits
            passed = [m for m in live.MODES if all(row[1] != m for row in bad)]
            live.check(len(passed) == counts['modes'])
            print(arm, key, len(bad), missing.total(), [missing[q] for q in range(6)],
                  passed if len(passed)<7 else len(passed))


if __name__ == '__main__':
    audit()
