"""Compare six frozen columns with the pre-existing per-request evaluation."""
from collections import Counter, defaultdict
from pathlib import Path
import sys
import json

import score246 as s
from score246 import bounds
from capture291b import HERE, a, c, check, pins, ARMS, OUT as FORECAST, verify_or_write

OUT = HERE/'score291b.json'


def q0_delta(split, old, new):
    # Largest net increase in routine exclusions over allowed joint assignments.
    known,linked,_ = split
    def count(rows):
        return sum((old[i]&1)-(new[i]&1) for i,q in rows if q==0)
    return count(known)+sum(max(count(zip(ids,ys,strict=True)) for ys in variants)
                            for ids,variants in linked)


def passed(limits):
    return all(r[4][0] and bounds.robust(r) for r in limits)


def grade(ref,rows,totals,cells,counts):
    labels,pairs,first,split = ref
    known,coupled,hint = split
    check(hint['n']==len(rows))
    cols = dict(zip(ARMS,zip(*rows,strict=True),strict=True))
    for name,col in cols.items():
        tab = cells[name]
        limits = bounds.extrema(known,coupled,col)
        bounds.integrate(totals[name],limits)
        d = counts[name]
        d.update(n=len(rows),unresolved=len(rows)-len(labels),runs=1,
                 complete=int(all(r[4][0] for r in limits)),passed=int(passed(limits)))
        base = cols['base'+name[-2:]]
        for k in ('base','single'):
            d['max_more_q0_vs_'+k] += q0_delta(split,cols[k+name[-2:]],col)
        for j,q in labels:
            s.b.tally(tab['q'+str(q)],col[j],q,base[j])
            if j in first:
                s.b.tally(tab['first'],col[j],q,base[j])
        for q,left,right in pairs:
            truth = 1<<q
            for key in ('pairs','pair_q'+str(q)):
                tab[key].update(n=1,correct=int(col[left]==1 and col[right]==truth),
                    routine=int(col[left]==1), other=int(col[right]==truth),
                    routine_excluded=int(not col[left]&1),other_excluded=int(not col[right]&truth),
                    reverse=int(col[right]==1 and col[left]==truth),
                    same=int(col[left]==col[right] and col[right].bit_count()==1),
                    uncertain=int(col[left].bit_count()>1 or col[right].bit_count()>1))


def run(folder,root):
    data = json.loads(FORECAST.read_bytes())
    check(data['pins']==pins() and tuple(data['arms'])==ARMS)
    stats = {}
    records = data['records']
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = {mode:(defaultdict(lambda:bounds.extrema([],[],[])),
                        defaultdict(lambda:defaultdict(Counter)),defaultdict(Counter))
                  for mode in c.MODES}
        for i,rec in enumerate(source):
            ref = s.evaluation(rec,part)
            for mode in c.MODES:
                rows = c.unpack(records.pop(f'{part}/{i}/{mode}'),len(ARMS))
                grade(ref,rows,*tables[mode])
        for mode,(limits,cells,counts) in tables.items():
            group = {}
            for name in ARMS:
                check(counts[name]['n']==(6088 if part=='r08b' else a.N[part]))
                group[name] = dict(totals=counts[name],cells=cells[name],
                    limits=limits[name], passed=passed(limits[name]),
                    by_phase=[bool(r[4][0] and bounds.robust(r)) for r in limits[name]])
            stats[part+'/'+mode] = group
        print(part,flush=True)
    check(not records)
    total = {}
    for name in ARMS:
        all_counts = Counter()
        joined = defaultdict(Counter)
        conditions = 0
        for g in stats.values():
            all_counts.update(g[name]['totals'])
            conditions += int(g[name]['passed'])
            for cell,values in g[name]['cells'].items():
                joined[cell].update(values)
        check(all_counts['n']==458500 and all_counts['n']==all_counts['unresolved']+
              sum(joined[f'q{q}']['n'] for q in range(6)))
        total[name] = dict(counts=all_counts,cells=joined,conditions=conditions)
    joint = total['joint81']
    rules = {k:dict(more_conditions=joint['conditions']>total[k+'81']['conditions'],
                    more_pairs=joint['cells']['pairs']['correct']>total[k+'81']['cells']['pairs']['correct'],
                    no_q0_growth=all(g['joint81']['totals']['max_more_q0_vs_'+k]<=0 for g in stats.values()))
             for k in ('base','single')}
    return dict(forecast=a.c.digest(FORECAST),totals=total,results=stats,
                rules=rules,replace=all(all(t.values()) for t in rules.values()),
                timing=None,corporate=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
