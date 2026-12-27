"""Audit conservative refinements under all compatible reference assignments."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import capture224d as frozen
from capture224d import HERE, a, b, c, check, verify_or_write
from bounds224 import s

LOCK = '732a8b37a6ff61cae3aaa5b650d4feb7e1c9ae8730480a34a2e68f0baf44519d'
PRIOR = '8d1c46219f790ed432364f0e69c9e8ba34295fde19f4ac492b170cdebd4f9bdf'
DEST = HERE/'score224d.json'
NAMES = ('base_fixed',*frozen.NAMES)


def forecasts():
    data = json.loads(frozen.SEAL.read_bytes())
    check(verify_or_write(frozen.SEAL,data,False)==LOCK and data['pins']==frozen.pins())
    check(data['methods']==list(frozen.NAMES) and data['source']==s.LOCK)
    allowed = frozenset(tuple(t) for t in data['allowed'])
    result = {}
    for key,rows in s.jobs():
        more = s.sealed.decode(data['jobs'].pop(key))
        check(more==list(frozen.convert(rows,allowed)))
        result[key] = [(x[0],*y[:3]) for x,y in zip(rows,more,strict=True)]
    check(not data['jobs'])
    return result


def changes(known,coupled,masks,base):
    # A new exclusion is an error introduced on a formerly covered request.
    def cost(i,q):
        return int(bool(base[i]&(1<<q)) and not masks[i]&(1<<q))
    lo = hi = sum(cost(i,q) for i,q in known)
    for indices,assignments in coupled:
        outcomes = [sum(cost(i,q) for i,q in zip(indices,y,strict=True)) for y in assignments]
        lo += min(outcomes)
        hi += max(outcomes)
    return dict(min_added=lo,max_added=hi,changed=sum(x!=y for x,y in zip(masks,base,strict=True)))


def audit(folder,root):
    prior = json.loads(b.DEST.read_bytes())
    check(verify_or_write(b.DEST,prior,False)==PRIOR)
    s.order.provenance(root)
    jobs = forecasts()
    totals = defaultdict(lambda:b.extrema([],[],[]))
    runs = defaultdict(Counter)
    rates = defaultdict(Counter)
    for part in (*a.PARTS,'r08b'):
        bound = part=='r08b'
        records = c.linked.f.m.source(root) if bound else a.source(folder,part)
        for i,rec in enumerate(records):
            refs,pairs = s.linked(rec) if bound else s.ordinary(rec)
            if bound:
                known,coupled = [(j,ref[0]) for j,ref in enumerate(refs)],[]
            else:
                known,coupled,info = b.split(rec)
                check(info['n']==len(refs))
            for mode in (c.linked.MODES if bound else c.f.p.MODES):
                data = jobs.pop(f'{part}/{i}/{mode}')
                check(len(data)==len(refs))
                base = [v[0] for v in data]
                for j,name in enumerate(NAMES):
                    key = f'{part}/{mode}/{name}'
                    masks = [r[j] for r in data]
                    check(all((x==y or (y.bit_count()==1 and y&x==y and x.bit_count()>1))
                              for x,y in zip(base,masks,strict=True)))
                    t = b.extrema(known,coupled,masks)
                    b.integrate(totals[key],t)
                    full = all(r[4][0]>0 for r in t)
                    passed = all(b.robust(r) for r in t)
                    runs[key].update(n=1,six=int(full),passing=int(passed),
                                     passing_six=int(full and passed),
                                     certain_failure=int(any(b.impossible(r) for r in t)))
                    rates[key+'/change'].update(changes(known,coupled,masks,base))
                    for pos,(truth,first,edge,alt) in enumerate(refs):
                        if truth is None:
                            rates[key+'/unknown']['n'] += 1
                            continue
                        for q,tag in [(truth,'q'),(truth if first else None,'first_q'),
                                      (alt,'reconstructed_q')]:
                            if q is not None:
                                s.earlier.tally(rates[key+f'/{tag}{q}'],masks[pos],q,base[pos])
                    for q,l,r in pairs:
                        check(refs[l][0]==0 and refs[r][0]==q)
                        x,y = masks[l],masks[r]
                        rates[key+f'/same_q{q}'].update(n=1,both=int(x==1 and y==1<<q),
                                      routine_excluded=int(not x&1),target_excluded=int(not y&(1<<q)))
        print(part,flush=True)
    check(not jobs)
    values = {k:b.summarize(t) for k,t in totals.items()}
    for key,v in values.items():
        if key.endswith('/base_fixed') and not key.startswith('r08b/'):
            check(v==prior['extrema'][key] and runs[key]==prior['runs'][key])
        for q in range(6):
            check(rates[key+f'/q{q}']['loss']==0)
    return dict(extrema=values,runs=runs,rates=rates,lock=LOCK,
                script=a.c.digest(Path(__file__)),corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==3 or sys.argv[3:]==['--write'])
    result = audit(Path(sys.argv[1]),Path(sys.argv[2]))
    print(verify_or_write(DEST,result,len(sys.argv)==4))
