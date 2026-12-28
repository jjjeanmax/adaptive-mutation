"""Audit paired gates and both boundary conventions on frozen forecasts."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys

import capture281b as b
from capture281b import f, a, HERE, check, verify_or_write
import score281 as old
from score281 import base, ARMS, summary

LOCK = '7a0967f7b4ea10f30878844f707b52d7e0f8a4ae904d1db33e4caa2d3b9d951a'
DEST = HERE/'score281b.json'


def score(root):
    check(a.c.digest(b.DEST)==LOCK and a.c.digest(f.DEST)==b.LOCK)
    doc = json.loads(b.DEST.read_bytes())
    ref = json.loads(f.DEST.read_bytes())
    check(doc['pins']==b.pins() and ref['pins']==f.pins())
    archive = f.originals()
    base.order.provenance(root)
    groups = {v:defaultdict(lambda:defaultdict(Counter)) for v in base.VIEWS}
    evidence = {v:defaultdict(Counter) for v in base.VIEWS}
    failures = {v:defaultdict(Counter) for v in base.VIEWS}
    previous = defaultdict(Counter)
    dropped = Counter()
    passes = {v:defaultdict(dict) for v in base.VIEWS}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = base.reference(rec)
        tags = base.order.ordering(rec)
        pairs,first = base.groups(refs)
        labels = {v:base.phases(refs,tags,v) for v in groups}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            entry = doc['records'].pop(key)
            before, after, used = f.unpack(entry)
            dropped[mode] += entry[3]
            full = archive[f'{i}/{entry[4]}']
            masks = list(zip(full,before,after,used,strict=True))
            if mode in ('clean','silent'):
                check(before==after and not any(used))
            if mode in f.MODES:
                original, initial, allowed = f.unpack(ref['records'].pop(key))
                check(original==before)
                for j,active in enumerate(allowed):
                    if used[j]:
                        check(active and initial[j]==after[j])
                    if active and not initial[j] & (1<<refs[j][3]):
                        previous[f'{i}/{j}'].update(
                            n=1, before=int(tags[j]=='before'), returned=int(refs[j][0]==refs[j][9]),
                            kept=int(used[j]), ordered_wrong=int(not initial[j] & (1<<labels['ordered'][j])))
            for view, states in labels.items():
                rows = summary(states, masks, first, pairs)
                check(bool(rows['gates'])==(i in f.trial.FULL))
                if rows['gates']:
                    passes[view][mode][i] = rows['gates']
                for k, row in rows.items():
                    groups[view][mode][k].update(row)
                for j,active in enumerate(used):
                    if active:
                        evidence[view][mode].update(
                            matching_full=int(after[j]==full[j]),
                            new_correct_with_window=int(refs[j][0]<refs[j][1] and after[j]==1<<states[j]))
                if i in f.trial.FULL:
                    for q in range(6):
                        row = rows[f'q{q}']
                        for metric, fail in [('rate',5*row['next/correct']<4*row['n']),
                                             ('excluded',20*row['next/excluded']>row['n'])]:
                            if fail:
                                failures[view][mode][f'q{q}/{metric}'] += 1
    check(not doc['records'] and not ref['records'])
    totals = {}
    for view, cases in groups.items():
        by_group = defaultdict(lambda:defaultdict(Counter))
        for mode, rows in cases.items():
            check(rows['all']['n']==6088 and rows['first']['n']==93
                  and rows['pairs']['n']==524 and rows['q03']['n']==3)
            group = mode.partition('/')[0]
            block = by_group[group]
            for k,row in rows.items():
                block[k].update(row)
            for name in ARMS:
                block['all_four'][name] += int(rows['gates'][name]==4)
            block['failures'].update(failures[view][mode])
            block['evidence'].update(evidence[view][mode])
            block['exposure'].update(modes=1,missing=dropped[mode])
        totals[view] = by_group
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__)),
                          boundaries=a.c.digest(Path(base.order.__file__)),
                          criteria=a.c.digest(Path(base.__file__)),
                          summary=a.c.digest(Path(old.__file__))),
                initial_exclusions=previous, totals=totals, runs=passes, dropped=dropped,
                by_mode=groups, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)==3))
