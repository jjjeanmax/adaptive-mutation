"""Offline checks and ceilings on correcting selected phases with all others fixed."""
from collections import Counter
import json
from pathlib import Path
import sys

import score287 as s
from score287 import check

HERE = Path(__file__).parent
ARMS = ('original', 'pair', 'continued')
FULL = (4, 5, 10, 11)
SCORE = 'c054c283694dd1e2eb8e0bfa30e60c5364e3afbe6dea4fe5c70ecd8c0bb2999a'


def ceiling(cells, modes):
    failures = Counter()
    strata = Counter()
    deficit = [0] * 6
    for mode in modes:
        mask = 0
        for i in FULL:
            rows = cells[f'{i}/{mode}']
            check(len(rows) == 6)
            for q, (n, correct, excluded) in enumerate(rows):
                check(n > 0 and min(correct, excluded) >= 0 and correct + excluded <= n)
                missing = max(0, (4*n + 4)//5 - correct)
                deficit[q] += missing
                if missing or excluded > n//20:
                    mask |= 1 << q
        failures[mask] += 1
        strata[mode.split('/')[1]] += not mask
    # Subset S may repair any failure for phases in S, but cannot repair
    # failure of any other phase. No estimated phases enter the subset.
    best = [sum(n for fail, n in failures.items() if not fail & ~allowed)
            for allowed in range(64)]
    check(best[63] == 192 and best[0] == failures[0])
    return dict(by_failed_mask=dict(failures), ceiling_by_allowed_mask=best,
                shortfall=deficit, passed_by_pattern=dict(strata))


def verify():
    doc = s.load()
    data = json.loads(s.DEST.read_bytes())
    check(s.a.c.digest(s.DEST) == SCORE and data['forecasts'] == s.LOCK)
    check(s.a.c.digest(Path(s.__file__)) == data['scorer'])
    check(data['delivery'] is data['corporate'] is None)
    old = s.c.earlier.load(s.base.DEST, s.c.earlier.ARCHIVE, s.base.pins)
    modes = sorted(k[2:] for k in doc['records'] if k.startswith('0/'))
    check(len(modes) == 195 and len(doc['records']) == 12*195)
    missing = [k for k in modes if '/' in k]
    check(len(missing) == 192 and set(modes)-set(missing) == {'opening','silent','clean'})
    totals = Counter()
    for i in range(12):
        for mode in modes:
            key = f'{i}/{mode}'
            raw = s.c.unpack(doc['records'][key])
            check(raw[0] == s.base.unpack(old.pop(key))[1])
            for arm, masks in zip(ARMS, raw[:3], strict=True):
                for group in (['all_192', mode.split('/')[0]] if '/' in mode else [mode]):
                    totals[arm, group, 'n'] += len(masks)
                    totals[arm, group, 'ambiguous'] += sum(m.bit_count() > 1 for m in masks)
                    totals[arm, group, 'changed'] += sum(a != b for a,b in zip(raw[0], masks, strict=True))
    check(not old and len(data['runs']) == 2*3*4*195)
    check(len(doc['controls']) == 145 and doc['controls'].keys() == data['controls']['cases'].keys())
    for name, entry in doc['controls'].items():
        raw = s.c.unpack(entry)
        for arm, masks in zip(ARMS, raw[:3], strict=True):
            r = data['controls']['cases'][name][arm]
            check(r['n'] == len(masks) and r['correct'] == masks.count(1))
            check(r['q1'] == masks.count(2) and r['excluded'] == sum(m % 2 == 0 for m in masks))
    out = {}
    for view in ('primary','ordered'):
        for arm in ARMS:
            prefix = f'{view}/{arm}/'
            cells = {k[len(prefix):]: v for k,v in data['runs'].items() if k.startswith(prefix)}
            check(len(cells) == 4*195)
            groups = data['archive'][view][arm]['groups']
            for (method, group, metric), value in totals.items():
                if method == arm:
                    check(groups[group]['all'][metric] == value)
            result = ceiling(cells, missing)
            check(result['ceiling_by_allowed_mask'][0] == groups['all_192']['gates']['all_four'])
            out[view+'/'+arm] = result
    return dict(score=SCORE, bounds=out)


if __name__ == '__main__':
    check(sys.argv[1:] in ([], ['--write']))
    print(s.verify_or_write(HERE/'bounds287.json', verify(), len(sys.argv) > 1))
