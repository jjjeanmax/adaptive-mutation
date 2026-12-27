"""Exact additive worst margins over complete serial assignments, never per row."""
from collections import Counter, defaultdict
from pathlib import Path
import json
import sys

import score224 as s
from score224 import HERE, a, c, check, verify_or_write

LOCK = '40936147e4edb6aed951b8b19d88208d87ebfee3f856d38019329e9b00a2acac'
METHODS = ('base_fixed','ordered_fixed','bag_fixed','expand','union')
FIELDS = ('min_correct','max_correct','min_retained','max_retained','min_n','max_n')
DEST = HERE/'bounds224.json'


def blocks(events,clients):
    """Emit complete, feasible blocks. Include the tail beyond the study window."""
    stream = [(e['received_s'],i,None,e['status']) for i,e in events.items()]
    stream.extend((e['time_s'],None,a.REF.ACTORS.index(e['actor']),e['status']) for e in clients)
    stream.sort(key=lambda t:t[0])
    check(all(x[0]<y[0] for x,y in zip(stream,stream[1:])))
    paths = {((None,None),())}
    keys = []
    for _,ident,line,code in stream:
        if ident is not None:
            keys.append(ident)
            paths = {((code,two) if owner==0 else (one,code),trace+(owner,))
                     for (one,two),trace in paths for owner in (0,1)
                     if (one,two)[owner] is None}
        else:
            paths = {((None,two) if line==0 else (one,None),trace)
                     for (one,two),trace in paths if (one,two)[line]==code}
        check(paths and code is not None)
        if any(state==(None,None) for state,_ in paths):
            check(all(state==(None,None) for state,_ in paths))
            yield tuple(keys),tuple(sorted(trace for _,trace in paths))
            keys = []
            paths = {((None,None),())}
    check(not keys)


def split(rec):
    keys = [k for _,k,e in a.ARCH.p.events(rec) if e['target']!='peer']
    refs = list(s.earlier.prev.reference(rec))
    check(len(refs)==len(keys))
    imprecise = Counter()
    coupled = []
    position = {key:i for i,key in enumerate(keys)}
    known = []
    for seq,roles in blocks(a.REF.direct(rec),rec['clients']):
        kept = [(j,position[k]) for j,k in enumerate(seq) if k in position]
        if not kept:
            continue
        indexes = []
        for j,i in kept:
            lanes = {v[j] for v in roles}
            lane,y,q,_,_ = refs[i]
            check(lanes==({0,1} if lane is None else {lane}))
            if lane is None:
                imprecise['unresolved'] += 1
                imprecise['same_phase'] += int(q==0)
            else:
                check(y==(q if lane else 0))
            indexes.append(i)
        phases = {tuple(refs[i][2]*v[j] for j,i in kept) for v in roles}
        if len(phases)>1:
            coupled.append((tuple(indexes),tuple(sorted(phases))))
            imprecise['coupled_blocks'] += 1
        else:
            known.extend(zip(indexes,phases.pop(),strict=True))
    check(sorted([i for i,_ in known]+[i for ix,_ in coupled for i in ix])==list(range(len(keys))))
    imprecise['n'] = len(keys)
    return known,coupled,imprecise


def contribution(q,mask):
    return (1,int(mask==1<<q),int(not mask&(1<<q)))


def margins(v):
    n,correct,lost = v
    return 5*correct-4*n,n-20*lost


def objective(v,k):
    return (*margins(v),v[0])[k//2]*(1 if k%2==0 else -1)


def add(v,t):
    v[0] += t[0]
    v[1] += t[1]
    v[2] += t[2]


def extrema(known,coupled,masks):
    base = [[0,0,0] for _ in range(6)]
    for i,q in known:
        add(base[q],contribution(q,masks[i]))
    result = [[v.copy() for _ in FIELDS] for v in base]
    for indexes,variants in coupled:
        by_phase = {q:[] for y in variants for q in y}
        for y in variants:
            totals = {q:[0,0,0] for q in by_phase}
            for i,q in zip(indexes,y,strict=True):
                add(totals[q],contribution(q,masks[i]))
            for q,v in totals.items():
                by_phase[q].append(v)
        for q,choices in by_phase.items():
            for k,acc in enumerate(result[q]):
                chosen = min(choices,key=lambda v:(objective(v,k),v))
                add(acc,chosen)
    return result


def robust(bounds):
    return all(objective(bounds[k],k)>=0 for k in (0,2))


def impossible(bounds):
    return any(objective(bounds[k],k)>0 for k in (1,3))


def integrate(total,part):
    for dst,src in zip(total,part,strict=True):
        for v,t in zip(dst,src,strict=True):
            add(v,t)


def summarize(totals):
    return {f'q{q}':dict(zip(FIELDS,records,strict=True),
              robust=robust(records),impossible=impossible(records),
              low=[margins(records[0])[0],margins(records[2])[1]],
              high=[margins(records[1])[0],margins(records[3])[1]])
            for q,records in enumerate(totals)}

def audit(folder):
    observed = json.loads(s.DEST.read_bytes())
    check(verify_or_write(s.DEST,observed,False)==LOCK)
    outputs = dict(s.jobs())
    totals = defaultdict(lambda:extrema([],[],[]))
    runs = defaultdict(Counter)
    info = defaultdict(Counter)
    for part in a.PARTS:
        for i,rec in enumerate(a.source(folder,part)):
            known,coupled,uncertain = split(rec)
            info[part].update(uncertain)
            for mode in c.f.p.MODES:
                rows = outputs.pop(f'{part}/{i}/{mode}')
                check(len(rows)==uncertain['n'])
                for method in METHODS:
                    idx = s.METHODS.index(method)
                    values = extrema(known,coupled,[r[idx] for r in rows])
                    key = f'{part}/{mode}/{method}'
                    all_classes = all(t[4][0]>0 for t in values)
                    good = all(robust(t) for t in values)
                    runs[key].update(n=1,passing=int(good),six=int(all_classes),
                              passing_six=int(good and all_classes),
                              certain_failure=int(any(impossible(t) for t in values)))
                    integrate(totals[key],values)
        check(info[part]['n']==a.N[part])
        check(info[part]['unresolved']==observed['rows'][part+'/clean/base_fixed/unresolved']['n'])
        print(part,info[part],flush=True)
    check(all(k.startswith('r08b/') for k in outputs) and len(outputs)==24)
    return dict(extrema={k:summarize(t) for k,t in totals.items()},runs=runs,
                scope=info,predictions=s.LOCK,earlier=LOCK,script=a.c.digest(Path(__file__)),
                corporate=None,timely=None)


if __name__=='__main__':
    check(len(sys.argv)==2 or sys.argv[2:]==['--write'])
    result = audit(Path(sys.argv[1]))
    print(verify_or_write(DEST,result,len(sys.argv)==3))
