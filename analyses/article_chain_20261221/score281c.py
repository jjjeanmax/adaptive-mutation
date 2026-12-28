"""Audit new service corroboration versus 281B in each run and loss mode."""
from base64 import b64decode
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import zlib

import capture281c as c
from capture281c import a, b, f, HERE, check, verify_or_write
import score281 as old
from score281 import base, ARMS, summary

LOCK = 'dbd2c3a8a9ef67b95642e8a2297f5e84131ef859d5b05cfd2d892f0290cf0fd6'
DEST = HERE/'score281c.json'


def ordinary(rows):
    saved = json.loads(c.control.DEST.read_bytes())['normal']
    totals = Counter()
    cells = {}
    for key, (encoded, digest) in rows.items():
        data = zlib.decompress(b64decode(encoded,validate=True))
        check(a.pin(data)==digest and len(data)==675)
        previous = c.control.unpack(saved.pop(key), len(c.control.FIELDS))
        counts = Counter(n=len(data))
        for value, item in zip(data, previous, strict=True):
            counts['changed_vs_prior'] += value!=item[0]
            for name, result in [('joint',value), ('baseline279b',item[0]), ('repeated279b',item[5])]:
                counts[name+'/correct'] += result==1
                counts[name+'/excluded'] += not result & 1
        cells[key] = counts
        totals.update(counts)
    check(not saved and len(cells)==20)
    return dict(total=totals, cases=cells)


def score(root):
    check(a.c.digest(c.DEST)==LOCK and a.c.digest(b.DEST)==c.LOCK)
    doc = json.loads(c.DEST.read_bytes())
    ref = json.loads(b.DEST.read_bytes())
    check(doc['pins']==c.pins() and ref['pins']==b.pins())
    archive = f.originals()
    base.order.provenance(root)
    groups = {v:defaultdict(lambda:defaultdict(Counter)) for v in base.VIEWS}
    failed = {v:defaultdict(Counter) for v in base.VIEWS}
    passes = {v:defaultdict(dict) for v in base.VIEWS}
    mistakes = {v:defaultdict(Counter) for v in base.VIEWS}
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = base.reference(rec)
        tags = base.order.ordering(rec)
        pairs,first = base.groups(refs)
        labels = {v:base.phases(refs,tags,v) for v in groups}
        for mode in b.MODES:
            key = f'{i}/{mode}'
            entry = doc['records'].pop(key)
            earlier = ref['records'].pop(key)
            before, after, used = f.unpack(entry)
            check(f.unpack(earlier)[1]==before and earlier[3:]==entry[3:])
            full = archive[f'{i}/{entry[4]}']
            masks = list(zip(full,before,after,used,strict=True))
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
                        rows['extra'].update(equal=int(after[j]==full[j]),
                            new_correct_with_window=int(refs[j][0]<refs[j][1] and after[j]==1<<states[j]))
                        if not after[j] & (1<<states[j]):
                            mistakes[view][f'{i}/{j}'][mode.partition('/')[0]] += 1
                for k, row in rows.items():
                    groups[view][mode][k].update(row)
    check(not doc['records'] and not ref['records'])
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
    return dict(pins=dict(forecasts=LOCK,scorer=a.c.digest(Path(__file__)),
                          boundaries=a.c.digest(Path(base.order.__file__)),
                          criteria=a.c.digest(Path(base.__file__)),
                          summary=a.c.digest(Path(old.__file__))),
                mistakes=mistakes, totals=totals, runs=passes, control=ordinary(doc['control']),
                by_mode=groups, corporate=None, delivery=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST, score(Path(sys.argv[1])), len(sys.argv)==3))
