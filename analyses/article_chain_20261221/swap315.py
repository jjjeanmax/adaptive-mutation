"""One observed GET then another. Compare latency exchanges on the Cartesian product."""
from collections import Counter
from functools import lru_cache
from itertools import product
from pathlib import Path
from statistics import median_low
import json
import sys
import zlib
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture315 as joint
from capture315 import p,x,check,c,fit
from score314b import add


def incidents(root):
    path=joint.file('r06','clean')
    check(x.sha(path)==json.loads((p.HERE/'pins315.json').read_bytes())[path.name])
    data=path.read_bytes()
    check(data[:32]==joint.seal())
    raw=zlib.decompress(data[64:])
    pos=0
    pairs=[]
    n=0
    for r in p.rows(root,'r06'):
        lane=r['slots'].get('agent')
        active=fit.GapHistory(quantum_ns=1000)
        seen=False
        for e,j in p.wire(r,'clean'):
            t,kind,k,m,w,_=e
            pos+=c.LATENCY.size
            if kind:
                if k==lane and not seen:
                    active.returned(t,m,w)
                continue
            codes=joint.OUT.unpack_from(raw,pos)
            pos+=joint.OUT.size
            if k!=lane or seen:
                continue
            v=active.enter(t,m)
            if r['calls'][j][6]!=1:
                continue
            n+=1
            seen=True
            if v and v[0:3]==[0,0,0] and v[6]==-2:
                check(len(active.items)==2)
                start,_,_,finish=active.items[0]
                pairs.append(((finish-start,t-finish),codes[:4]))
    check(n==180 and pos==len(raw))
    return n,pairs


def routine():
    doc=json.loads((p.HERE/'routine315b.json').read_bytes())
    pairs=[]
    for row in doc['rows']:
        a,b=row['calls'][-2:]
        if len(row['calls'])==2 and a['method']==b['method']==0 and a['status']==200:
            u=a['finish']-a['start']
            gap=b['start']-a['finish']
            if 0<u and 0<gap and u+gap<=2000*fit.MS:
                pairs.append((u,gap))
    return len(doc['rows']),pairs


def compare(i,model,attacks,routine):
    quantum=fit.QUANTA[i//2]

    @lru_cache(maxsize=None)
    def code(vector):
        return model.predict(vector)[0]

    @lru_cache(maxsize=None)
    def key(u,g):
        lane=fit.GapHistory(quantum_ns=quantum)
        lane.enter(0,0)
        lane.returned(u,0,200)
        v=lane.enter(u+g,0)
        return tuple(v) if v is not None else None

    for durations,actual in attacks:
        check(code(key(*durations))==actual[i])
    stats={}
    for mode in ('same','gap','service','both'):
        incident,normal,bins=Counter(),Counter(),Counter()
        for ((a,t),_), (b,u) in product(attacks,routine):
            first,second=(b,a) if mode in ('service','both') else (a,b)
            left,right=(u,t) if mode in ('gap','both') else (t,u)
            va,vb=key(first,left),key(second,right)
            add(incident,code(va),1)
            add(normal,code(vb),0)
            bins[va,vb]+=1
        table={}
        for name,weighted in [('all',True),('distinct_pairs',False)]:
            answer=Counter()
            for (va,vb),n in bins.items():
                a,b=code(va),code(vb)
                weight=n if weighted else 1
                answer.update(n=weight,correct=weight*int(a==1 and b==0),
                    reversed=weight*int(a==0 and b==1),unknown=weight*int(a==6 or b==6),
                    equal_vector=weight*int(va==vb),same_decision=weight*int(a==b),
                    expired=weight*int(va is None or vb is None))
            table[name]=answer
        def unique(rows,q):
            result=Counter()
            for v in rows:
                add(result,code(v),q)
            return result
        stats[mode]=dict(incident=incident,routine=normal,**table,
            distinct_incident=unique({a for a,_ in bins},1),
            distinct_routine=unique({b for _,b in bins},0))
    for k in ('all','distinct_pairs'):
        check(stats['same'][k]['correct']==stats['both'][k]['reversed'])
        check(stats['gap'][k]['correct']==stats['service'][k]['reversed'])
    return stats


def summary(rows,n):
    def describe(v):
        return [min(v),median_low(v),max(v)]
    return dict(total=n,used=len(rows),gap_ns=describe([x[1] for x in rows]),
                duration_ns=describe([x[0] for x in rows]))


if __name__=='__main__':
    n,inc=incidents(Path(sys.argv[1]))
    m,other=routine()
    result={name:compare(i,model,inc,other) for i,(name,model) in
            enumerate(zip(fit.ARMS,joint.models(),strict=True))}
    files=('PLAN315S.md','swap315.py','routine315b.json','pins315.json')
    x.save(p.HERE/'swap315.json',dict(models=result,incidents=summary([k for k,_ in inc],n),
           routine=summary(other,m),pins={f:x.sha(p.HERE/f) for f in files}))
