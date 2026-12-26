"""Exact finite-sample separability of measured operations, distinct from predictions."""
from collections import Counter, defaultdict
from itertools import permutations
from pathlib import Path
import sys
import bounds204 as b
import capture211c as u
import score211 as earlier
from capture211c import c,ARCH,t,p,v,check,HERE,digest,ordinary
from phase_request_routine_prefix import signature

PIN = '784b3bc2a2b598114b4b37cfba4053cb216c97544515f6c1bf23d8679e14c4fe'
VIEWS = ('six','service','rotations','objects')


def project(full):
    steps,open_row = full
    (method,service,_,_,_), = open_row
    prior = []
    for group in steps[-6:]:
        if len(group)!=1:
            prior.clear()
        else:
            m,h,_,_,code = group[0]
            prior.append((m,code,h))
    short = signature(method,service,prior) or (method,())
    # Quotient again when dropping objects. Never preserve a service ordering
    # chosen with more information than the restricted observer possesses.
    n = max(item[1] for group in steps+(open_row,) for item in group)+1
    check(n<=3)
    def keep(rotations):
        return min((tuple(tuple(sorted((m,ids[h],code,r if rotations else False)
                                       for m,h,_,r,code in group)) for group in steps),
                    method,ids[service]) for ids in permutations(range(n)))
    return short,keep(False),keep(True),full


def columns(raw):
    seen = b.observations(p.c.r.batches(raw),[row[2][1] for row in raw])
    out = []
    for j,(full,_) in seen:
        check(j==len(out))
        out.append(project(full))
    check(len(raw)==len(out))
    return out


def ceiling(groups):
    # Rows are (number of q4, number of r08 q0, number of local q0).
    # If not choosing q4, retaining every class is feasible and costs zero.
    rows = list(groups)
    n,a,b0 = map(sum,zip(*rows,strict=True))
    limits = a//20,b0//20
    chosen = {(0,0):0}
    mixed = []
    isolated = 0
    for target,routine,local in rows:
        if not target:
            continue
        if not routine and not local:
            isolated += target
            continue
        mixed.append((target,routine,local))
        for (a0,b1),prev in list(chosen.items()):
            costs = a0+routine,b1+local
            if costs[0]<=limits[0] and costs[1]<=limits[1]:
                chosen[costs] = max(chosen.get(costs,0),prev+target)
    best = max(chosen.values())
    cost = min(k for k,v0 in chosen.items() if v0==best)
    return dict(n=n,archive=a,local=b0,limits=limits,maximum=isolated+best,
                required=(4*n+4)//5,one_optimal_cost=cost,without_conflict=isolated,
                mixed=sorted(mixed),meets_q4=5*(isolated+best)>=4*n)


def row_metrics(counts,mask,alternative,matched,truth):
    check(1<=mask<=63 and matched in (0,1))
    check(alternative==(17 if matched and mask==16 else mask))
    counts['n'] += 1
    counts.update(matches=int(matched),changed=int(alternative!=mask),
                  before=int(mask==truth),after=int(alternative==truth),
                  excluded_before=int(not mask&truth),excluded_after=int(not alternative&truth))


def audit(root):
    check(digest(HERE/'sealed211c.json')==PIN and digest(HERE/'sealed211.json')==u.SEAL)
    doc = p.c.read('sealed211c')
    check(doc['pins']==u.pins() and u.develop()=={
        u.signature(m,s,tuple((a,code,h) for a,code,h in items)) for m,items,s in doc['book']})
    frozen = p.c.read('sealed211')['jobs']
    scores = defaultdict(Counter)
    matches = defaultdict(Counter)
    observed = []
    for i,rec in enumerate(ARCH.m.source(root)):
        raw = ARCH.m.incoming(rec)
        projected = columns(raw)
        refs = earlier.old.old.prior.b.reference(rec)
        pairs,_ = earlier.old.old.prior.b.groups(refs)
        for key,row in zip(projected,refs,strict=True):
            if row[3] in (0,4):
                observed.append((key,'target' if row[3] else 'archive'))
        for mode in v.MODES:
            for case in c.prior.CASES:
                name = f'r08b/{mode}/{i}/{case}'
                cols = doc['jobs'].pop(name)
                check(cols[0]==frozen[name][0] and len(cols)==3)
                answers = list(zip(*(earlier.zlib.decompress(earlier.b64decode(col,validate=True))
                                     for col in cols),strict=True))
                for (first,second,hit),r in zip(answers,refs,strict=True):
                    row_metrics(scores[f'{mode}/{case}/q{r[3]}'],first,second,hit,1<<r[3])
                for q,left,right,_ in pairs:
                    if q==4:
                        matches[mode+'/'+case].update(n=1,
                            before=int(answers[left][0]==1 and answers[right][0]==16),
                            after=int(answers[left][1]==1 and answers[right][1]==16))
    check(not doc['jobs'])
    records = p.c.read('live207b')['rows']
    check(digest(HERE/'live207b.json')==ordinary.LIVE)
    ordinary.grade(records)
    for (calls,_),job,outputs in zip(records,ordinary.l.design(),t.unpack(doc['heldout']),strict=True):
        group = 'long' if job[3] else 'short'
        raw = [(row[2],(str(i),'line',(svc,path),m),('line',200))
               for i,((svc,m,path),row) in enumerate(zip(ordinary.l.inputs(job[3]),calls,strict=True))]
        for key,r,out in zip(columns(raw)[-24:],calls[-24:],outputs,strict=True):
            check(out[0]==r[5][0])
            row_metrics(scores[group],*out,1)
            observed.append((key,group))
    check(Counter(source for _,source in observed)=={
          'long':576,'short':576,'archive':4337,'target':157})
    result = {}
    for j,view in enumerate(VIEWS):
        for kind in ('short','long','both'):
            groups = defaultdict(lambda:[0,0,0])
            for features,source in observed:
                if source in (kind,'target','archive') or kind=='both':
                    groups[features[j]][{'target':0,'archive':1}.get(source,2)] += 1
            result[view+'/'+kind] = ceiling(groups.values())
    return dict(seal=PIN,ceilings=result,actual=scores,pairs=matches,
                book=len(doc['book']),measured_latency=None,corporate=None)


if __name__=='__main__':
    t.save('score211c',audit(Path(sys.argv[1])),sys.argv[2:])
