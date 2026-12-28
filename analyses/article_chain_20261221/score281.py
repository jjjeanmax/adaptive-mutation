"""Score immutable estimates. Delivery is not recorded in this replay."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture281 as f
from capture281 import a, check, HERE, verify_or_write
import score267b as base

LOCK = '78e288980fa0ee0dae10eca539d56b5b8ff7969a2756cfebab69612f18d614cb'
DEST = HERE/'score281.json'
ARMS = ('intact', 'original', 'next')


def summary(labels, masks, first, pairs):
    rows = defaultdict(Counter)
    for j, (q, (intact, before, after, seen)) in enumerate(zip(labels, masks, strict=True)):
        bit = 1 << q
        point = Counter(n=1, recovered=seen, changed=int(after!=before),
                        added=int(after==bit and before!=bit), lost=int(after!=bit and before==bit),
                        new_exclusions=int(bool(before & bit) and not after & bit),
                        new_wrong_single=int(after!=before and after!=bit and after.bit_count()==1),
                        new_vs_intact=int(bool(intact & bit) and not after & bit),
                        restored=int(after==bit==intact and before!=bit))
        for name, value in zip(ARMS, (intact,before,after), strict=True):
            point[name+'/correct'] = int(value==bit)
            point[name+'/excluded'] = int(not value & bit)
            point[name+'/ambiguous'] = int(value.bit_count()>1)
        rows[f'q{q}'].update(point)
        if j in first:
            rows['first'].update(point)
    parts = [rows[f'q{q}'] for q in range(6)]
    for part in parts:
        rows['all'].update(part)
    for q, x, y, _ in pairs:
        check(labels[x]==0 and labels[y]==q)
        row = dict(n=1)
        for col, name in enumerate(ARMS):
            row[name+'/correct'] = int(masks[x][col]==1 and masks[y][col]==1<<q)
        rows['pairs'].update(row)
        if q==3:
            rows['q03'].update(row)
    for name in ARMS:
        passed = base.gate([dict(n=p['n'], correct=p[name+'/correct'],
                                 excluded=p[name+'/excluded']) for p in parts])
        if passed is not None:
            rows['gates'][name] = int(passed)
    return rows


def score(root):
    check(a.c.digest(f.DEST)==LOCK)
    doc = json.loads(f.DEST.read_bytes())
    check(doc['pins']==f.pins())
    archive = f.originals()
    base.order.provenance(root)
    groups = {v:defaultdict(lambda:defaultdict(Counter)) for v in base.VIEWS}
    dropped = Counter()
    passes = {v:defaultdict(dict) for v in base.VIEWS}
    ties = Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = base.reference(rec)
        tags = base.order.ordering(rec)
        ties.update(tags)
        pairs,first = base.groups(refs)
        labels = {v:base.phases(refs,tags,v) for v in groups}
        for mode in f.MODES:
            key = f'{i}/{mode}'
            entry = doc['records'].pop(key)
            old, new, used = f.unpack(entry)
            dropped[mode] += entry[3]
            full = archive[f'{i}/{entry[4]}']
            masks = list(zip(full,old,new,used,strict=True))
            if mode in ('clean','silent'):
                check(old==new and not any(used))
            for view, states in labels.items():
                rows = summary(states, masks, first, pairs)
                check(bool(rows['gates'])==(i in f.trial.FULL))
                if rows['gates']:
                    passes[view][mode][i] = rows['gates']
                for k, row in rows.items():
                    groups[view][mode][k].update(row)
    check(not doc['records'])
    totals = {}
    for view, cases in groups.items():
        by_group = defaultdict(lambda:defaultdict(Counter))
        for mode, rows in cases.items():
            check(rows['all']['n']==6088 and rows['first']['n']==93
                  and rows['pairs']['n']==524 and rows['q03']['n']==3)
            group = mode.partition('/')[0]
            for label in (group,mode.rsplit('/',1)[0]) if '/' in mode else (group,):
                for k,row in rows.items():
                    by_group[label][k].update(row)
                for name in ARMS:
                    by_group[label]['all_four'][name] += int(rows['gates'][name]==4)
                by_group[label]['exposure'].update(modes=1, missing=dropped[mode])
        totals[view] = by_group
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__)),
                          boundaries=a.c.digest(Path(base.order.__file__)),
                          criteria=a.c.digest(Path(base.__file__))),
                ties=ties, totals=totals, runs=passes, dropped=dropped,
                by_mode=groups, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)==3))
