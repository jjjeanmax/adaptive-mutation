"""Exact exclusion budgets for the existing contrast26 archive. No online decisions."""
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
from pathlib import Path
import json
import sqlite3
import sys

ROOT = Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT / 'closed_loop'))
from contrast26 import audit as a
from reservation import monitor


def detailed_cells():
    data = a.load(a.PIN, a.INDEX)
    with closing(sqlite3.connect((a.OBS/'recipient.sqlite').as_uri()+'?mode=ro', uri=True)) as db:
        rows = a.reconcile(data, db)
    summary = dict(a.score(rows), pin=a.PIN, index=a.INDEX,
                   calls=len(data['calls']), sqlite_rows=4*len(rows))
    a.check(summary==json.loads((a.run.BASE/'result.json').read_bytes()))
    tables = defaultdict(lambda:defaultdict(Counter))
    for i, row in enumerate(rows):
        if row['arm']!='phase':
            continue
        tick = data['issued'][2*i]['tick']
        _,_,records = a.run.view(*data['calls'][i*14:i*14+3])
        who = records[0]['reply']['identity']
        _,keep,facts,service = monitor.check_inputs(who,records,tick)
        code, = monitor.classify(who['operation'],service)
        grant,work,receipt = [item['reply']['answer'] for item in records]
        x,y,z = grant['grant'],work['target'],receipt['box']
        key = (facts,keep,x is not None,x==y,y==z,x==z)
        a.check(row['truth'] in ('q0',code))
        tables[code][key][row['truth']] += 1
    return {q:[(c['q0'],c[q]) for c in table.values()] for q,table in tables.items()}


def frontier(cells, b0, bj):
    # For each attainable exclusion pair, maximize the count of correct singletons.
    best = {(0,0):0}
    for x,y in cells:
        nxt = {}
        for (f,g),gain in best.items():
            for e,h,add in ((0,0,0),(0,y,x),(x,0,y)):
                key = f+e,g+h
                if f+e<=b0 and g+h<=bj:
                    nxt[key] = max(nxt.get(key,0),gain+add)
        best = nxt
    return best


def pooled(tables):
    n0 = sum(x for cells in tables.values() for x,_ in cells)
    best = {0:0}
    for cells in tables.values():
        bj = sum(y for _,y in cells)//20
        part = frontier(cells,n0//20,bj)
        nxt = {}
        for f,prior in best.items():
            for (extra,_),gain in part.items():
                if f+extra <= n0//20:
                    nxt[f+extra] = max(nxt.get(f+extra,0),prior+gain)
        best = nxt
    return max(best.values())


def verify():
    # Exhaustively cross-check the recurrence on small tables, including ties.
    for cells in product(((1,1),(2,0),(0,1),(1,3)),repeat=3):
        for b0,bj in ((0,0),(0,1),(1,2),(4,5)):
            seen = {}
            for decisions in product(range(3),repeat=len(cells)):
                gain = f = g = 0
                for d,(x,y) in zip(decisions,cells):
                    if d==1:
                        gain += x
                        g += y
                    if d==2:
                        gain += y
                        f += x
                if f<=b0 and g<=bj:
                    seen[f,g] = max(seen.get((f,g),0),gain)
            a.check(seen==frontier(cells,b0,bj))
    tables = detailed_cells()
    a.check(set(tables)==set(a.PHASES[1:]))
    histogram = Counter({(4,2):4,(1,1):4,(1,3):4,(1,0):4,(0,1):4,(2,0):2,(0,2):2})
    a.check(all(Counter(cells)==histogram for cells in tables.values()))
    totals = [sum(x for cells in tables.values() for x,_ in cells)]
    totals += [sum(y for _,y in tables[q]) for q in a.PHASES[1:]]
    a.check(totals==[160]+[32]*5)
    required = [(4*n+4)//5 for n in totals]
    unrestricted = sum(max(x,y) for cells in tables.values() for x,y in cells)
    # Bound correct q0 alone with a separate cap on every other role.
    ordinary_upper = 0
    for cells in tables.values():
        gains = [0]*(1+sum(y for _,y in cells)//20)
        for x,y in cells:
            old = gains.copy()
            for k in range(y,len(gains)):
                gains[k] = max(old[k],old[k-y]+x)
        ordinary_upper += gains[-1]
    # An explicit witness, using disjoint groups for the two singleton decisions.
    picks = [2,2,2,1,1]
    correct = [0]*6
    excluded = [0]*6
    for j,q in enumerate(a.PHASES[1:],1):
        pool = sorted(tables[q])
        pool.remove((1,1))
        correct[0] += 1
        excluded[j] += 1
        for _ in range(picks[j-1]):
            pool.remove((1,3))
            correct[j] += 3
            excluded[0] += 1
        for x,y in pool:
            if x*y==0:
                correct[0] += x
                correct[j] += y
    a.check(all(20*e<=n for e,n in zip(excluded,totals)))
    a.check(sum(correct)==pooled(tables)==109 and ordinary_upper==correct[0]==45)
    a.check(all(c*160>=ordinary_upper*n for c,n in zip(correct,totals)))
    a.check(unrestricted==240 and sum(required)==258)
    return dict(totals=totals,required=required,all_required=sum(required),
                unlimited=unrestricted,max_correct=sum(correct),correct_witness=correct,
                excluded_witness=excluded,max_minimum=[ordinary_upper,totals[0]])


if __name__=='__main__':
    print(verify())
