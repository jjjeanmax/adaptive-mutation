"""Audit sealed predictions before timing. Preserve every unknown client block."""
from collections import Counter, defaultdict
import json
from pathlib import Path
import sys
import capture246 as cap
from capture246 import HERE, a, ARMS, MODES, check, verify_or_write
from score232 import b, bounds, change
from score138 import reference
from score199 import groups

LOCK = '39724983f4f68d3634ba9c2dee5a9069270dea91cd7ca5a3e4c4907a2f6b3108'
OUT = HERE/'score246.json'


def sealed():
    d = json.loads(cap.PATH.read_bytes())
    check(a.c.digest(cap.PATH)==LOCK and d['pins']==cap.pins())
    check(d['arms']==list(ARMS) and d['modes']==list(MODES))
    check(d['corporate'] is d['delivery'] is None)
    return d


def evaluation(rec,part):
    if part=='r08b':
        refs = reference(rec)
        pairs,first = groups(refs)
        labels = [(j,r[3]) for j,r in enumerate(refs)]
        return labels,[(q,l,r) for q,l,r,_ in pairs],first,(labels,[],Counter(n=len(refs)))
    refs = list(b.prev.reference(rec))
    pairs = list(b.paired(refs,list(b.observations(rec))))
    labels = [(j,row[1]) for j,row in enumerate(refs) if row[0] is not None]
    first = {j for j,row in enumerate(refs) if row[3]=='strict'}
    return labels,pairs,first,bounds.split(rec)


def grade(labels,pairs,first,split,rows):
    known,coupled,hint = split
    base = [x[0] for x in rows]
    check(hint['n']==len(rows))
    for arm,col in zip(ARMS,zip(*rows,strict=True),strict=True):
        cells = defaultdict(Counter)
        metrics = bounds.extrema(known,coupled,col)
        delta = Counter(change(known,coupled,base,col))
        delta.update(runs=1,n=len(rows),unresolved=len(rows)-len(labels),
                     changed=sum(x!=y for x,y in zip(base,col,strict=True)))
        complete = all(x[4][0] for x in metrics)
        delta.update(complete=int(complete),passed=int(complete and all(map(bounds.robust,metrics))))
        for j,q in labels:
            b.tally(cells[f'q{q}'],col[j],q,base[j])
            if j in first:
                b.tally(cells['first'],col[j],q,base[j])
            if col[j]!=base[j]:
                cells['changes'].update({f'q{q}_to_q{col[j].bit_length()-1}':1})
        for q,left,right in pairs:
            ok = col[left]==1 and col[right]==1<<q
            for key in ('pairs',f'pair_q{q}'):
                cells[key].update(n=1,correct=int(ok),routine_excluded=int(not col[left]&1),
                                  other_excluded=int(not col[right]&(1<<q)))
        yield arm,delta,metrics,cells


def score(folder,root):
    raw = sealed()['records']
    counts = defaultdict(Counter)
    totals = defaultdict(lambda:bounds.extrema([],[],[]))
    runs = defaultdict(list)
    cells = defaultdict(lambda:defaultdict(Counter))
    control = json.loads((HERE/'score232.json').read_bytes())
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        for i,rec in enumerate(source):
            ref = evaluation(rec,part)
            for mode in MODES:
                rows = cap.unpack(raw.pop(f'{part}/{i}/{mode}'))
                for arm,d,limits,local in grade(*ref,rows):
                    name = f'{part}/{mode}/{arm}'
                    counts[name].update(d)
                    bounds.integrate(totals[name],limits)
                    for key,v in local.items():
                        cells[name][key].update(v)
                    runs[name].append(dict(measures=d,phases=[p[0] for p in limits],
                                           worst=[bounds.margins(p[0])[0:1]+bounds.margins(p[2])[1:]
                                                  for p in limits],changes=local['changes'],
                                           pairs=local['pair_q3']))
        print(part,flush=True)
    check(not raw)
    summary = {}
    for key,v in counts.items():
        part,mode,arm = key.split('/')
        limits = bounds.summarize(totals[key])
        check(v['n']==(6088 if part=='r08b' else a.N[part]))
        check(sum(cells[key][f'q{q}']['n'] for q in range(6))==v['n']-v['unresolved'])
        if arm=='base' and part!='r08b':
            check(limits==control['limits'][f'{part}/{mode}/every'])
        if part=='r08b':
            check(cells[key]['pairs']['n']==524 and cells[key]['first']['n']==93)
            if arm=='base':
                correct = sum(cells[key][f'q{q}']['correct'] for q in range(6))
                check(correct==dict(clean=5609,both_bursts=5465)[mode])
        summary[key] = dict(totals=v,cells=cells[key],limits=limits,runs=runs[key])
    return dict(seal=LOCK,script=a.c.digest(Path(__file__)),results=summary,
                delivery=None,corporate=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    print(verify_or_write(OUT,score(Path(sys.argv[1]),Path(sys.argv[2])),len(sys.argv)==4))
