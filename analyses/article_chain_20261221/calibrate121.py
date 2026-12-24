"""Replay both probability vectors and audit calibration of the last received cut."""
from bisect import bisect_right
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import math
import sys
import numpy as np
import measure121 as m
from measure121 import z, require, STEP, pack, sha, HERE
from stale117 import visible, GRID, DUE


def metrics(values,temperature):
    if not values:
        return {'n':0}
    p=np.asarray([v[0] for v in values],dtype=np.float64)
    y=np.asarray([v[1] for v in values],dtype=np.int64)
    require(p.shape==(len(y),6) and np.all(p>0) and np.max(np.abs(p.sum(1)-1))<1e-10
            and min(y)>=0 and max(y)<6 and math.isfinite(temperature) and temperature>0,'probability')
    # Softmax(logit / T) raised to T and renormalised is the unscaled softmax.
    raw=p**temperature
    raw/=raw.sum(1)[:,None]
    top=p.max(1)
    right=p.argmax(1)==y
    report=dict(n=len(y),before=m.f.stats(raw,y),after=m.f.stats(p,y),bands=[])
    for lo,hi in ((0,.8),(.8,.9),(.9,.95),(.95,.99),(.99,1.)):
        take=(top>=lo)&((top<hi) if hi<1 else (top<=1))
        n=int(take.sum())
        report['bands'].append(dict(lower=lo,n=n,right=int(right[take].sum()),
                                    probability_sum=math.fsum(top[take])))
    require(sum(v['n'] for v in report['bands'])==len(y),'bin coverage')
    return report


def replay(root,mode):
    trace=z.read(mode+'121_trace')
    require(trace['mode']==mode and trace['weights']==m.PIN and trace['files']==m.binding(mode)
            and len(trace['runs'])==216,'input binding')
    weights=m.load()
    joint=m.Joint(weights)
    data={name:{k:[] for k in ('all','slow_early','slow_rest')} for name in weights}
    total=early=slow=0
    for i,((r,_,messages,raw),saved) in enumerate(zip(m.streams(root,mode),trace['runs'],strict=True)):
        codes,costs=m.decode(saved[1]),m.decode(saved[2])
        require(len(codes)==len(costs)==len(messages)==477 and
                all(type(c) is int and c>0 for c in costs),'ticks')
        _,times,_=z.s.timed([[v[0]+c,v[0]+c,*v[1:5]] for v,c in zip(raw,costs,strict=True)])
        probabilities={}
        digest=sha256()
        for (tick,batch,packet,_,ten,ok),code in zip(messages,codes,strict=True):
            status='observed' if ok else 'empty_window'
            payload=pack([batch,packet,ten,status])
            choices,p=joint.step(('scope',str(i)),tick,*z.parse(payload)[:2],tick==480,ten,status)
            require([choices[k] for k in m.NAMES]==code and
                    bool(p['paired'])==bool(p['server']),'match')
            digest.update(payload)
            digest.update(pack([choices,p]))
            probabilities[tick*STEP]=p
        require(not joint.features.state and digest.hexdigest()==saved[0],'sealed probability')
        timeline=[(cut,at,6) for cut,at in zip(probabilities,times,strict=True)]
        ts,qs=z.stats.reference(r)
        for t,item in zip(GRID,visible(timeline,GRID),strict=True):
            j=bisect_right(ts,t)-1
            require(j>=0,'truth')
            total+=1
            is_slow=r['profile']=='slower_agent'
            is_early=t-ts[j]<DUE
            slow+=is_slow
            early+=is_slow and is_early
            if item is None:
                continue
            for name,p in probabilities[item[0]].items():
                if p:
                    row=(p,qs[j])
                    data[name]['all'].append(row)
                    if is_slow:
                        data[name]['slow_early' if is_early else 'slow_rest'].append(row)
    require((total,early,slow)==(102816,4331,34272),'grid')
    report={k:{part:metrics(values,weights[k]['temperature']) for part,values in groups.items()}
            for k,groups in data.items()}
    return dict(mode=mode,retrospective=True,trace=sha(HERE/(mode+'121_trace.json')),
                population=dict(all=total,slow_early=early,slow_rest=slow-early),models=report)


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in m.MODES,'mode')
    with localcontext() as ctx:
        ctx.prec=60
        result=replay(Path(root),mode)
    z.stats.write(mode+'121_calibration',result,flags)
    print(mode,result['models']['paired']['all']['n'])
