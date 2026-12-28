"""Grade the four supplemental columns with identical phase, pair and timing rules."""
from collections import defaultdict, Counter
import json
from pathlib import Path
import sys
import capture292b as trial
from capture292b import HERE, ALTS, a, c, check, old, verify_or_write

OUT = HERE/'score292b.json'


def grade(part,rec,i,mode,cols,before,tab):
    ref = old.s.evaluation(rec,part)
    labels,pairs,first,split = ref
    known,linked,hint = split
    end = [t[0]<t[1] for t in old.s.reference(rec)] if part=='r08b' else None
    n = len(before)
    check(n==hint['n'])
    if mode=='clean':
        cols = [(r[1],)*4 for r in before]
    for name,pred in zip(ALTS,zip(*cols,strict=True),strict=True):
        check(len(pred)==n)
        cells,limits,growth,counts = tab[name]
        old.bounds.integrate(limits,old.bounds.extrema(known,linked,pred))
        counts.update(n=n,unresolved=n-len(labels))
        for j,q in labels:
            z = pred[j]
            old.s.b.tally(cells['q'+str(q)],z,q,before[j][1])
            old.s.b.tally(cells['vs_both'],z,q,before[j][2])
            if j in first:
                old.s.b.tally(cells['first'],z,q,before[j][1])
            if end is not None:
                cells['timing'].update(n=1,positive=int(end[j]),correct=int(end[j] and z==1<<q))
        for col,key in ((1,'joint'),(2,'both')):
            prior = [r[col] for r in before]
            growth[key].update(old.delta(split,prior,pred))
            counts[key] += sum(x!=y for x,y in zip(prior,pred,strict=True))
            for q,left,right in pairs:
                now = pred[left]==1 and pred[right]==1<<q
                was = prior[left]==1 and prior[right]==1<<q
                cell = cells['pairs_'+key]
                cell.update(n=1,correct=int(now),gain=int(now and not was),loss=int(was and not now))


def run(folder,root):
    pred = json.loads(trial.OUT.read_bytes())
    raw = json.loads(old.trial.OUT.read_bytes())
    prior = json.loads(old.OUT.read_bytes())
    check(a.c.digest(old.trial.OUT)==prior['forecast']==trial.SOURCE)
    check(pred['pins']==trial.pins() and tuple(pred['arms'])==ALTS)
    cond = {}
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = {m:defaultdict(lambda:(defaultdict(Counter),old.bounds.extrema([],[],[]),
                      defaultdict(Counter),Counter())) for m in c.MODES}
        for i,rec in enumerate(source):
            for m,tab in tables.items():
                key = f'{part}/{i}/{m}'
                before = old.decode(raw['records'].pop(key))
                cols = None if m=='clean' else c.unpack(pred['records'].pop(key),4)
                grade(part,rec,i,m,cols,before,tab)
        for m,tab in tables.items():
            tag = f'{part}/{m}'
            cond[tag] = {k:dict(cells=cells,limits=limits,growth=growth,counts=counts,
                passed=old.passed(limits)) for k,(cells,limits,growth,counts) in tab.items()}
        print(part,flush=True)
    check(not raw['records'] and not pred['records'])
    totals = {}
    ctrl = prior['totals']['joint']
    for name in ALTS:
        cells = defaultdict(Counter)
        conditions = 0
        counts = Counter()
        for tab in cond.values():
            item = tab[name]
            conditions += item['passed']
            counts.update(item['counts'])
            for k,v in item['cells'].items():
                cells[k].update(v)
        for j in range(6):
            cells['known'].update(cells[f'q{j}'])
        check(counts['n']==458500 and counts['unresolved']==4864)
        checks = dict(conditions=conditions>ctrl['conditions'],
            pairs=cells['pairs_joint']['correct']>ctrl['cells']['pairs']['correct'],
            first=cells['first']['correct']>=ctrl['cells']['first']['correct'],
            no_growth=all(max(t[name]['growth']['joint'].values())<=0 for t in cond.values()))
        totals[name] = dict(cells=cells,conditions=conditions,counts=counts,checks=checks,
                            passed=all(checks.values()),diagnostic=name.startswith('true'))
    return dict(forecast=a.c.digest(trial.OUT),source=prior['forecast'],totals=totals,
                conditions=cond,external=None,measured_delivery=None)


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
