"""Pair-level complementarity of two existing frozen sets of answers, on r08b only."""
from collections import Counter,defaultdict
import json
from pathlib import Path
import sys

import capture293 as new
import score257c as prior
import score267b as protocol
from capture293 import HERE, a, rule, check, verify_or_write

OUT=HERE/'contrast293.json'
LOCK='51ae45603c2e91594740b2dfa3075e38355e881455b94d6dc314f35368e3832e'


def compare(x,y,q):
    bit=1<<q
    a,b=x==bit,y==bit
    return dict(n=1,prior=int(a),current=int(b),overlap=int(a and b),
        only_prior=int(a and not b),only_current=int(b and not a),neither=int(not a and not b),
        prior_exc=int(not x&bit),current_exc=int(not y&bit),both_exc=int(not (x|y)&bit))


def evaluate(root):
    check(a.c.digest(new.OUT)==LOCK and a.c.digest(prior.p.DEST)==prior.LOCK)
    latest=json.loads(new.OUT.read_bytes())
    prev=json.loads(prior.p.DEST.read_bytes())
    check(latest['pins']==new.pins() and prev['pins']==prior.p.pins())
    protocol.order.provenance(root)
    grades=json.loads((HERE/'score293.json').read_bytes())
    stats=defaultdict(lambda:defaultdict(Counter))
    order=Counter()
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs=protocol.reference(rec)
        tags=protocol.order.ordering(rec)
        pairs,first=protocol.groups(refs)
        order.update(tags)
        for mode in prior.MODES:
            rows=new.decode(latest['records'][f'r08b/{i}/{mode}'])
            older=prior.p.unpack(prev['records'].pop(f'{i}/{mode}'))
            left=[x[1] for x in older]
            right=[rule.choose(x[5:10],x[10] if x[10]<2 else None) for x in rows]
            for view in protocol.VIEWS:
                phase=protocol.phases(refs,tags,view)
                tab=stats[f'{mode}/{view}']
                runs=[Counter() for q in range(6)]
                for j,(r,q,x,y) in enumerate(zip(refs,phase,left,right,strict=True)):
                    t=compare(x,y,q)
                    runs[q].update(t)
                    slots=['all',f'q{q}',tags[j],'linked' if rows[j][10]<2 else 'unlinked']
                    if j in first:
                        slots.append('first')
                    if r[0]<r[1]:
                        slots.append('positive')
                    for key in slots:
                        tab[key].update(t)
                if all(t['n'] for t in runs):
                    for key in ('prior','current'):
                        ok=all(5*t[key]>=4*t['n'] and 20*t[key+'_exc']<=t['n'] for t in runs)
                        tab['full_runs'][key]+=int(ok)
                    tab['full_runs']['n']+=1
                for q,l,h,_ in pairs:
                    check(phase[l]==0 and phase[h]==q)
                    m,n=1,1<<q
                    p=left[l]==m and left[h]==n
                    r=right[l]==m and right[h]==n
                    sep=m in (left[l],right[l]) and n in (left[h],right[h])
                    for k in ('pairs',f'pair_q{q}'):
                        tab[k].update(n=1,prior=int(p),current=int(r),either=int(p or r),
                            only_prior=int(p and not r),only_current=int(r and not p),
                            different=int(sep and not (p or r)),neither=int(not sep))
    check(order['before']==98 and order['after']==7 and not prev['records'])
    for mode in prior.MODES:
        t=stats[f'{mode}/primary']
        check(t['all']['prior']==(5831 if mode=='clean' else 5669))
        expected=grades['conditions'][f'r08b/{mode}']['methods']['restored_matched']['cells']
        for field in ('known','linked','unlinked','first','pairs'):
            check(expected[field]['correct']==t['all' if field=='known' else field]['current'])
        for view in protocol.VIEWS:
            g=stats[f'{mode}/{view}']
            for key in ('prior','current'):
                g['full_sample'][key]=int(all(5*g[f'q{q}'][key]>=4*g[f'q{q}']['n']
                         and 20*g[f'q{q}'][key+'_exc']<=g[f'q{q}']['n'] for q in range(6)))
    return dict(results=stats,order=order,new=LOCK,prior=prior.LOCK,
        provenance=a.c.digest(Path(protocol.order.__file__)),measured_delivery=None)


if __name__=='__main__':
    check(sys.argv[2:] in ([],['--write']))
    print(verify_or_write(OUT,evaluate(Path(sys.argv[1])),bool(sys.argv[2:])))
