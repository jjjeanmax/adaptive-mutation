"""Expand only from r05 validation outcomes. Never read a test input here."""
from collections import Counter, defaultdict
from fractions import Fraction
import json
from pathlib import Path
import sys

import capture224 as c
from capture224 import f, a, HERE, check, HandlerPhase, verify_or_write
from phase_request_set_expansion import combine, fixed, Expansion

DEST = HERE/'expansion224.json'


def pins():
    paths = (Path(__file__),HERE/'PLAN224B.md',a.LAB/'phase_request_set_expansion.py')
    return dict(models=c.pins(),added={x.name:a.c.digest(x) for x in paths})


def grow(data,modes):
    cost = {s:counts.total() for s,counts in data.items()}
    out = dict.fromkeys(data,0)
    total = sum(data.values(),Counter())
    for q in range(6):
        misses = {s:h for s,h in data.items() if not combine(s)[0]&(1<<q)}
        need = {m:sum(h[m,q] for h in misses.values())-total[m,q]//20 for m in modes}
        while max(need.values())>0:
            gains = {s:sum(min(max(0,need[m]),h[m,q]) for m in modes)
                     for s,h in misses.items()}
            key = min(gains,key=lambda s:(-Fraction(gains[s],cost[s]),-gains[s],s))
            check(gains[key]>0)
            out[key] |= 1<<q
            for m in modes:
                need[m] -= misses[key][m,q]
            del misses[key]
    return [[*s,out[s]] for s in sorted(out)]


def develop(folder):
    stamp = pins()
    models = (HandlerPhase(json.loads(c.short.MODEL.read_bytes())),*c.models())
    data = defaultdict(Counter)
    hard = Counter()
    for mode,kind,options,lane,q in f.visits(folder,'validation'):
        triple = fixed(options,kind,models)
        data[triple][mode,q] += 1
        mask,confidence = models[1].evidence(options,kind)
        if confidence==1_000_000 and not mask&(1<<q):
            hard[f'{mode}/q{q}'] += 1
            if triple[0]==1<<q:
                hard[f'{mode}/q{q}/base_ok'] += 1
    table = grow(data,f.p.MODES)
    obj = Expansion(table)
    cells = defaultdict(Counter)
    for s,counts in data.items():
        b,u = combine(s)
        y = obj.apply(s)
        check(b&y==b and b&u==b)
        for (m,q),n in counts.items():
            for method,answer in zip(('vote','union','expand'),(b,u,y)):
                for tag in ('all',f'q{q}'):
                    cells[f'{m}/{method}/{tag}'].update(n=n,correct=n*int(answer==1<<q),
                        excluded=n*int(not answer&(1<<q)),width=n*answer.bit_count())
    for m in f.p.MODES:
        for q in range(6):
            row = cells[f'{m}/expand/q{q}']
            check(0<row['n'] and 20*row['excluded']<=row['n'])
    check(stamp==pins())
    return dict(table=table,hard=hard,calibration=cells,pins=stamp)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = develop(Path(sys.argv[1]))
    print(len(result['table']),sum(bool(r[3]) for r in result['table']))
    print(verify_or_write(DEST,result,len(sys.argv)==3))
