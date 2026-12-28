"""Audit local timing separately from the scoring of the archived events."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import live257b as live
from live257b import a, check, HERE, MODES, s, verify_or_write

LOCK = '9dc6dbbf01312adcf3355ecd933ff0eb035d478bc204149b5ba68126e7cdcb24'
DEST = HERE/'score257b.json'


def sealed():
    check(a.c.digest(live.DEST)==LOCK)
    d = json.loads(live.DEST.read_bytes())
    check(d['arms']==list(live.ARMS) and d['pins']==live.pins())
    check(d['archive_delivery'] is d['corporate'] is None)
    for i in range(12):
        for mode in MODES:
            frames = {case:live.unpack(d['records'][f'{i}/{mode}/{case}'])
                      for case in live.TYPES}
            main = frames['valid']
            for case,rows in frames.items():
                counts = d['records'][f'{i}/{mode}/{case}']['counts']
                check(sum(x[12] for x in rows)==counts['linked'])
                check(sum(x[13] for x in rows)==counts['receive_before_use'])
                check(sum(x[14] for x in rows)==counts['under_limit'])
                check(counts['changed']==sum(x[:4]!=x[4:8] for x in rows))
                check(all(x[12] or x[:4]==x[4:8] for x in rows))
                if case!='valid':
                    check(counts['linked']==0 and counts['changed']==0)
                    check(all(x[:4]+x[8:12]==y[:4]+y[8:12]
                              for x,y in zip(rows,main,strict=True)))
    return d['records']


def value(name,row):
    if name<12:
        return row[name]
    return row[4+name%2]|row[6+name%2]


def score(root):
    data = sealed()
    previous = json.loads(s.DEST.read_bytes())['measures']
    cases = defaultdict(list)
    results = {}
    groups = defaultdict(list)
    tags = (*live.ARMS,'union_tree81','union_tree50')
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = s.s.reference(rec)
        pairs,first = s.s.groups(refs)
        for mode in MODES:
            rows = live.unpack(data[f'{i}/{mode}/valid'])
            check(len(refs)==len(rows))
            for q,left,right,_ in pairs:
                if q==3:
                    cases[mode].append(dict(masks=[list(row[:12]) for row in (rows[left],rows[right])],
                                            linked=[rows[left][12],rows[right][12]]))
            groups[mode].append((refs,rows,pairs,first))
    for mode in MODES:
        for index,name in enumerate(tags):
            cells = defaultdict(Counter)
            complete = passed = 0
            margins = []
            for refs,rows,pairs,first in groups[mode]:
                summary = [[0,0,0] for _ in range(6)]
                for j,(r,row) in enumerate(zip(refs,rows,strict=True)):
                    q = r[3]
                    mask = value(index,row)
                    old = row[index%4 if index<12 else index%2]
                    hit = int(mask==1<<q)
                    missing = int(not mask & (1<<q))
                    summary[q][0] += 1
                    summary[q][1] += hit
                    summary[q][2] += missing
                    slots = ['all',f'q{q}','boundary' if r[5] else 'interior']
                    if j in first:
                        slots.extend(('first',f'first_q{q}'))
                    if row[12]:
                        slots.extend(('linked',f'linked_q{q}'))
                    for slot in slots:
                        cell = cells[slot]
                        s.b.tally(cell,mask,q,old)
                        cell.update(changed=int(mask!=old),before_use=int(hit and row[13] and row[14]),
                                    positive=int(r[1]>r[0]),potential=int(hit and r[1]>r[0]))
                margins.append(summary)
                if all(n for n,_,_ in summary):
                    complete += 1
                    passed += all(5*h>=4*n and n>=20*e for n,h,e in summary)
                for q,left,right,_ in pairs:
                    idx = index%4 if index<12 else index%2
                    pair = value(index,rows[left])==1 and value(index,rows[right])==1<<q
                    old = rows[left][idx]==1 and rows[right][idx]==1<<q
                    for slot in ('pairs',f'pair_q{q}'):
                        cells[slot].update(n=1,correct=int(pair),gain=int(pair and not old),
                                           loss=int(old and not pair))
            if index<4:
                known = previous[f'r08b/{mode}/linked/'+s.COLUMNS[index]]
                for slot in ('all','first','pairs','pair_q3'):
                    for field in ('n','correct','excluded'):
                        check(cells[slot].get(field)==known['cells'][slot].get(field))
            check(complete==4 and cells['all']['n']==6088 and cells['pairs']['n']==524)
            results[f'{mode}/{name}'] = dict(cells=cells,passed=passed,complete=complete,
                                              per_run_n_h_e=margins)
    return dict(results=results,cases=cases,seal=LOCK,script=a.c.digest(Path(__file__)),
                archive_delivery=None,corporate=None)


if __name__ == '__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    print(verify_or_write(DEST,score(Path(sys.argv[1])),len(sys.argv)==3))
