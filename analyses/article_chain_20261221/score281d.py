"""Count paired transitions, guard regressions, and audit the integrated variant."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture281d as study
from capture281d import HERE, a, b, control, f, check, verify_or_write
import score281 as old
from score281 import ARMS, base, summary

LOCK = '1e74d7dca2db428a40b897cd9196a7d311da845fa8aa4aeff31abe232cdf03e2'
DEST = HERE/'score281d.json'


def ordinary(rows, prior):
    total = Counter()
    cells = {}
    for key, entry in rows.items():
        before, after, used = study.unpack(entry)
        previous = control.unpack(prior.pop(key), len(control.FIELDS))
        expected = bytes(v[5] for v in previous)
        check(before==expected and len(before)==675)
        counts = Counter(n=len(after), changed=sum(x!=y for x,y in zip(after,expected,strict=True)),
                         correct=after.count(1), excluded=sum(not v&1 for v in after),
                         activated=sum(used),ambiguous=sum(v.bit_count()>1 for v in after))
        cells[key] = counts
        total.update(counts)
    check(not prior and len(rows)==20)
    return dict(total=total,cases=cells,passed=sum(bool(base.gate([v])) for v in cells.values()))


def score(root):
    check(a.c.digest(study.DEST)==LOCK)
    doc = json.loads(study.DEST.read_bytes())
    check(doc['pins']==study.pins())
    earlier = json.loads(control.DEST.read_bytes())
    base.order.provenance(root)
    groups = {v:defaultdict(lambda:defaultdict(Counter)) for v in base.VIEWS}
    failed = {v:defaultdict(Counter) for v in base.VIEWS}
    passes = {v:defaultdict(dict) for v in base.VIEWS}
    mistakes = {v:defaultdict(Counter) for v in base.VIEWS}
    distinct = {v:defaultdict(set) for v in base.VIEWS}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = base.reference(rec)
        tags = base.order.ordering(rec)
        pairs,first = base.groups(refs)
        labels = {v:base.phases(refs,tags,v) for v in groups}
        intact = {mode:bytes(x[2] for x in control.unpack(earlier['records'].pop(f'{i}/{mode}'),4))
                  for mode in f.trial.MODES}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            before, after, used = study.unpack(doc['records'].pop(key))
            full = intact[mode.split('/',1)[1] if 'joint/' in mode else 'clean']
            masks = list(zip(full,before,after,used,strict=True))
            if mode=='clean':
                check(before==full)
            for view, states in labels.items():
                rows = summary(states, masks, first, pairs)
                check(bool(rows['gates'])==(i in f.trial.FULL))
                if rows['gates']:
                    passes[view][mode][i] = rows['gates']
                    for q in range(6):
                        row = rows[f'q{q}']
                        if 5*row['next/correct']<4*row['n']:
                            failed[view][mode][f'q{q}/rate'] += 1
                        if 20*row['next/excluded']>row['n']:
                            failed[view][mode][f'q{q}/excluded'] += 1
                for j,active in enumerate(used):
                    if active:
                        bit = 1<<states[j]
                        new = after[j]==bit and before[j]!=bit
                        slack = refs[j][0]<refs[j][1]
                        rows['extra'].update(equal=int(after[j]==full[j]),
                            new_correct_with_window=int(slack and new))
                        if '/' in mode and new:
                            for field in ('all','q'+str(states[j])):
                                distinct[view][field].add((i,j))
                                if slack:
                                    distinct[view][field+'/window'].add((i,j))
                        if not after[j] & bit and before[j] & bit:
                            mistakes[view][f'{i}/{j}'][mode.partition('/')[0]] += 1
                for k, row in rows.items():
                    groups[view][mode][k].update(row)
    check(not doc['records'] and not earlier['records'])
    totals = {}
    for view, cases in groups.items():
        by_group = defaultdict(lambda:defaultdict(Counter))
        for mode, rows in cases.items():
            check(rows['all']['n']==6088 and rows['first']['n']==93
                  and rows['pairs']['n']==524 and rows['q03']['n']==3)
            block = by_group[mode.partition('/')[0]]
            for k,row in rows.items():
                block[k].update(row)
            for name in ARMS:
                block['all_four'][name] += int(rows['gates'][name]==4)
            block['failures'].update(failed[view][mode])
        totals[view] = by_group
    unique = {v:{k:len(z) for k,z in data.items()} for v,data in distinct.items()}
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__)),
                          boundaries=a.c.digest(Path(base.order.__file__)),
                          criteria=a.c.digest(Path(base.__file__)),
                          summary=a.c.digest(Path(old.__file__))),
                mistakes=mistakes, totals=totals, runs=passes, distinct=unique,
                control=ordinary(doc['control'],earlier['normal']),
                by_mode=groups, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)==3))
