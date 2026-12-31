"""Audit what was actually shared in 385 before crediting a task signal."""
from collections import Counter
import json
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from capture385c import read, controls, series, check, HERE, store

FIELDS=('order','recipient','document','version')


def current(calls,verb):
    return len(calls)==2 and calls[0][verb]==0 and calls[0]['status']==200 and calls[1][verb]==0


def main():
    proof=json.loads((HERE/'check385e.json').read_bytes())['overlap']['1']
    opportunities=[]
    for r in series('316c'):
        events=[(t,q) for t,q in r['ref'] if t<r['stop']]
        for (start,q),end in zip(events,[t for t,q in events[1:]]+[r['stop']],strict=True):
            if q!=1:
                continue
            seen=[(c['send'],j['calls'][:i+1]) for j in r['episodes']
                  for i,c in enumerate(j['calls']) if start<c['send']<min(start+250000000,end)]
            if seen:
                t,prefix=min(seen)
                check(current(prefix,'verb') and 'request' not in prefix[-1])
                opportunities.append(t)
    count=Counter()
    context=Counter()
    for name in ('routine313','routine313b','routine313c','routine314','routine316'):
        rows=controls(name) if name=='routine316' else read(name)
        for r in rows:
            if not current(r['calls'],'method'):
                continue
            count[name]+=1
            if 'request' not in r or 'visible' not in r:
                context['no_channel']+=1
                continue
            eligible=[x for x in r['visible'] if x['received']<r['calls'][1]['start']]
            targets={x['need'] for x in eligible
                     if all(x[k]==r['request'][k] for k in FIELDS)}
            if len(targets)==1:
                goal=next(iter(targets))
                check((goal,r['audit']['unit']) in (('valuation','cents'),('replenishment','pieces')))
                context[goal]+=1
            elif not eligible:
                context['late_or_absent']+=1
            else:
                check(not targets and all(x['document']!=r['request']['document'] for x in eligible))
                context['different_object']+=1
    check(proof==[1,len(opportunities),sum(count.values())])
    budget=sum(count.values())//20
    eligible=context['valuation']+context['replenishment']
    out=dict(confirmed_observed_q1=len(opportunities),routine=dict(count),
             context=dict(context),minimum_covered_routine_for_default_q1=sum(count.values())-budget,
             shortfall=sum(count.values())-budget-eligible)
    print(out)
    store('overlap386.json',out)


if __name__=='__main__':
    main()
