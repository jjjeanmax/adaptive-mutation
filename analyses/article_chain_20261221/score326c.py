"""Join the sealed intake outputs with two alternative boundary annotations."""
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import capture326c as v
from capture326c import NAMES, check, c
from score299 import metadata

DEST = HERE/'scores326c.json'


def count(col, bit=1):
    return dict(n=len(col), correct=sum(x == bit for x in col),
                excluded=sum(not x & bit for x in col),
                uncertain=sum(x != bit and bool(x & bit) for x in col))


def controls(tests):
    results = {}
    for mode, series in tests.items():
        rows = [r for s in series for r in s]
        check(len(rows) == (800 if mode == 'challenge' else 2250))
        out = {k:count(col) for k, col in zip(NAMES, zip(*rows, strict=True), strict=True)}
        if mode == 'challenge':
            results['challenge_q3'] = {k:count(col, 8)
                for k, col in zip(NAMES, zip(*rows, strict=True), strict=True)}
        results[mode] = out
    check(results['opened']['base']['excluded'] == 1388)
    return results


def assess(root, data):
    refs = list(metadata(root))
    result = {}
    columns = {key: list(zip(*[iter(c.unpack(x))]*len(NAMES), strict=True))
               for key, x in data.items()}
    for view in ('primary', 'ordered'):
        for k, name in enumerate(NAMES):
            totals = [Counter() for q in range(6)]
            pairs = Counter()
            passed = 0
            failures = [0]*6
            for mode in c.MODES:
                ok = True
                for i, (windows, edges, _, labels) in enumerate(refs):
                    group = [Counter() for q in range(6)]
                    rows = columns[f'{i}/{mode}']
                    for row, q, ref in zip(rows, labels[view], windows, strict=True):
                        old, now, bit = row[0], row[k], 1 << q
                        added = bool(old & bit) and not now & bit
                        group[q].update(n=1, correct=now==bit, excluded=not now & bit,
                            uncertain=now!=bit and bool(now & bit), changed=old!=now,
                            new_exclusions=added, saved=not old & bit and bool(now & bit),
                            lost=old==bit and now!=bit, gained=old!=bit and now==bit,
                            positive_correct=now==bit and ref[0]<ref[1])
                    for j, g in enumerate(group):
                        totals[j].update(g)
                        if i in c.FULL:
                            check(g['n']>0)
                            if g['correct']*5 < g['n']*4 or g['excluded']*20 > g['n']:
                                ok = False
                                failures[j] += 1
                    for q, x, y, _ in edges:
                        if q != 3:
                            continue
                        check(labels[view][x] == 0 and labels[view][y] == 3)
                        yes = rows[x][k] == 1 and rows[y][k] == 8
                        pos = all(windows[j][0]<windows[j][1] for j in (x,y))
                        pairs.update(n=1, correct=yes, positive=pos, positive_correct=pos and yes,
                            clean_n=mode=='clean', clean_correct=mode=='clean' and yes)
                passed += ok
            check(pairs['n'] == 147 and pairs['clean_n'] == 3)
            check(sum(t['n'] for t in totals) == 298312)
            summary = {field:sum(t[field] for t in totals) for field in totals[0]}
            check(summary['n']==sum(summary[x] for x in ('correct','excluded','uncertain')))
            if name == 'union':
                check(summary['new_exclusions'] == 0)
            if name == 'base' and view == 'primary':
                check(summary['correct'] == 281906 and summary['excluded'] == 1339)
            result[f'{view}/{name}'] = dict(totals=summary, by_phase=totals, pairs=pairs,
                                              passes=passed, failed_groups=failures)
    return result


def score(root, pin):
    check(c.digest(v.DEST) == pin)
    doc = json.loads(v.DEST.read_bytes())
    check(doc['pins'] == v.pins() and doc['names'] == list(NAMES))
    out = controls(doc['controls'])
    views = assess(root, doc['records'])
    passed = {}
    for k in NAMES[1:]:
        g = out['opened'][k]
        passed[k] = (5*g['correct'] >= 4*g['n'] and 20*g['excluded'] <= g['n'] and
                     all(views[f'{a}/{k}']['passes'] == 49 and
                         views[f'{a}/{k}']['totals']['new_exclusions'] == 0
                         for a in ('primary','ordered')))
    return dict(forecasts=pin, controls=out, archive=views, preliminary=passed,
                fallback=sum(doc['disabled_before_issue'].values()), measured_latency=None)


if __name__ == '__main__':
    check(sys.argv[3:] in ([], ['--write']))
    print(c.t.verify_or_write(DEST, score(Path(sys.argv[1]), sys.argv[2]), len(sys.argv)==4))
