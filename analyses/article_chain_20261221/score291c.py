"""Post hoc compatibility study on the frozen forecasts of 291B."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys
import score291b as s
from score291b import HERE, FORECAST, a, c, check, bounds, verify_or_write
import phase_request_compatible as rule

OUT = HERE/'score291c.json'


def run(folder,root):
    rows = json.loads(FORECAST.read_bytes())['records']
    old = json.loads(s.OUT.read_bytes())
    check(old['forecast']==a.c.digest(FORECAST))
    total = defaultdict(Counter)
    details = {}
    conditions = 0
    for part in ('r08b',*a.PARTS):
        source = a.ARCH.m.source(root) if part=='r08b' else a.source(folder,part)
        tables = {mode:(defaultdict(Counter),bounds.extrema([],[],[])) for mode in c.MODES}
        for i,rec in enumerate(source):
            labels,pairs,first,split = s.s.evaluation(rec,part)
            known,linked,hint = split
            for mode in c.MODES:
                data = c.unpack(rows.pop(f'{part}/{i}/{mode}'),len(s.ARMS))
                base,_,joint,*_ = zip(*data,strict=True)
                refined = [rule.refine(j,b) for j,b in zip(joint,base,strict=True)]
                check(len(refined)==hint['n'])
                cells,limits = tables[mode]
                bounds.integrate(limits,bounds.extrema(known,linked,refined))
                for name,ctrl in (('base81',base),('joint81',joint)):
                    cells['worst_q0'][name] += s.q0_delta(split,ctrl,refined)
                for j,q in labels:
                    z = refined[j]
                    s.s.b.tally(cells['q'+str(q)],z,q,joint[j])
                    if j in first:
                        s.s.b.tally(cells['first'],z,q,joint[j])
                    if z!=joint[j]:
                        cells['refine_q'+str(q)].update(n=1,correct=int(z==1<<q),
                             wrong=int(z!=1<<q),new_error=int(z!=1<<q and bool(joint[j]&(1<<q))))
                for q,l,r in pairs:
                    cells['pairs'].update(n=1,correct=int(refined[l]==1 and refined[r]==1<<q))
        for mode,(cells,limits) in tables.items():
            tag = f'{part}/{mode}'
            ctrl = old['results'][tag]['joint81']['cells']
            for key,cell in cells.items():
                total[key].update(cell)
                if key in ctrl:
                    check(cell['n']==ctrl[key]['n'] and cell['correct']>=ctrl[key]['correct'])
            conditions += int(s.passed(limits))
            details[tag] = dict(cells=dict(cells),limits=limits,passed=s.passed(limits),
                                by_phase=[bool(r[4][0] and bounds.robust(r)) for r in limits])
        print(part,flush=True)
    check(not rows)
    criteria = {}
    for k in ('base81','joint81'):
        ref = old['totals'][k]
        criteria[k] = dict(more_conditions=conditions>ref['conditions'],
            more_pairs=total['pairs']['correct']>ref['cells']['pairs']['correct'],
            no_q0_growth=all(t['cells']['worst_q0'][k]<=0 for t in details.values()),
            first=total['first']['correct']>=ref['cells']['first']['correct'])
    return dict(forecast=old['forecast'],conditions=conditions,cells=dict(total),
        details=details,criteria=criteria,accepted=all(all(t.values()) for t in criteria.values()),
        code={p.name:a.c.digest(p) for p in (Path(rule.__file__),Path(__file__),HERE/'PLAN291C.md')})


if __name__=='__main__':
    check(sys.argv[3:] in ([],['--write']))
    print(verify_or_write(OUT,run(Path(sys.argv[1]),Path(sys.argv[2])),bool(sys.argv[3:])))
