"""Exact observation equivalence. No fitting and no external records."""
from collections import Counter, defaultdict
from itertools import product
from pathlib import Path
import json
import sys

from refine293c import (new, prior, protocol, HERE, a, check, verify_or_write, LOCK,
                        choices, ordinary, control_rows, OUT as BASE)

OUT = HERE/'aliases293d.json'


def orient(pair, idx):
    if idx is None:
        return frozenset(Counter(pair).items())
    return pair[idx], pair[1-idx]


def keys(base, pair, idx, kind, obs):
    require = (base, idx is not None)
    return (('answers', (*require,orient(pair,idx))),
            ('features', (*require,kind,frozenset(orient(h,idx) for h in obs))))


def control(model, evidence):
    p = ordinary.p
    prev = p.DispatchModel(json.loads(p.f.MODEL.read_bytes()))
    book = defaultdict(dict)
    counts = defaultdict(Counter)
    for count,n,first,case in product(ordinary.LENGTHS,ordinary.LENGTHS,(0,1),ordinary.CASES):
        previous = ordinary.replay(prev,count,n,first,True,case)
        current = control_rows(model,count,n,first,case,include_features=True)
        for (u,j,x,_,_), (v,k,pair,idx,kind,obs) in zip(previous,current,strict=True):
            check((u,j) == (v,k))
            ans = choices(x,pair,idx)[1]
            error = bool(x & 1 and not ans & 1)
            counts[case].update(n=1,new_exclusions=int(error))
            for cat,key in keys(x,pair,idx,kind,obs):
                for group in (('clean','pooled') if case == 'clean' else ('pooled',)):
                    tab = book[cat,group]
                    check(tab.setdefault(key,(ans,error)) == (ans,error))
    for case,t in counts.items():
        check(all(evidence['routine']['same/'+case]['refined'][k]==v for k,v in t.items()))
    return book


def ceilings(table):
    cap = 0
    mixed = 0
    for counts in table.values():
        cap += max(counts.values())
        mixed += int(len(counts)>1)
    return dict(n=sum(sum(t.values()) for t in table.values()),best=cap,
                mixed=mixed,unique=len(table))


def audit(root):
    check(a.c.digest(new.OUT) == LOCK and a.c.digest(prior.p.DEST) == prior.LOCK)
    evidence = json.loads(BASE.read_bytes())
    model = new.fit.load()
    observed = control(model,evidence)
    protocol.order.provenance(root)
    forecasts = json.loads(new.OUT.read_bytes())
    previous = json.loads(prior.p.DEST.read_bytes())
    check(forecasts['pins']==new.pins() and previous['pins']==prior.p.pins())
    counts = defaultdict(Counter)
    internal = defaultdict(lambda:defaultdict(Counter))
    predicted = defaultdict(dict)
    for i,rec in enumerate(a.ARCH.m.source(root)):
        refs = protocol.reference(rec)
        order = protocol.order.ordering(rec)
        pairs,_ = protocol.groups(refs)
        targets = {h for q,l,h,_ in pairs if q==3}
        for mode in prior.MODES:
            rows = new.decode(forecasts['records'][f'r08b/{i}/{mode}'])
            older = prior.p.unpack(previous['records'].pop(f'{i}/{mode}'))
            frames = new.c.frames(rec,'r08b',i,mode)
            phases = {v:protocol.phases(refs,order,v) for v in protocol.VIEWS}
            for j,(row,old,frame) in enumerate(zip(rows,older,frames,strict=True)):
                x, pair, idx = old[1],row[:2],row[10] if row[10]<2 else None
                ans = choices(x,pair,idx)[1]
                obs = {tuple(None if z is None else z[:new.pc.WIDTH] for z in h)
                       for h in new.c.options(*frame)}
                kind = frame[-1]
                check(new.predict(model,obs,kind)[0] == row[:5])
                for cat,key in keys(x,pair,idx,kind,obs):
                    check(predicted[cat].setdefault(key,ans) == ans)
                    for view, labels in phases.items():
                        q = labels[j]
                        label = f'{mode}/{view}/{cat}'
                        internal[label][key][q] += 1
                        gain = ans == 1<<q and ans != x
                        for group in ('clean','pooled'):
                            overlap = observed[cat,group].get(key)
                            check(overlap is None or overlap[0] == ans)
                            conflict = bool(overlap and overlap[1])
                            counts[label+'/'+group].update(n=1,match=int(overlap is not None),
                                changed=int(ans != x),gain=int(gain),
                                changed_match=int(ans != x and overlap is not None),
                                gain_conflict=int(gain and conflict),
                                incident_match=int(q != 0 and overlap is not None),
                                target=int(j in targets),target_new=int(j in targets and gain),
                                target_match=int(j in targets and overlap is not None),
                                target_conflict=int(j in targets and gain and conflict))
    check(not previous['records'])
    for k,t in counts.items():
        view = '/'.join(k.split('/')[:2])
        control_t = evidence['raw'][view]['refined']['all']
        check(t['target']==3 and t['n']==6088)
        check(t['gain']==control_t['gained'] and t['changed']==control_t['changed'])
    return dict(internal={k:ceilings(v) for k,v in internal.items()}, matches=counts,
                routine={'/'.join(k):len(v) for k,v in observed.items()},
                primary=LOCK,control=a.c.digest(BASE),external=None)


if __name__ == '__main__':
    check(sys.argv[2:] in ([], ['--write']))
    print(verify_or_write(OUT,audit(Path(sys.argv[1])),bool(sys.argv[2:])))
