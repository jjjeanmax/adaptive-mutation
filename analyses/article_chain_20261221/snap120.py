"""Paired delayed snapshots over the measured 120 clocks. Labels only enter the scoring stage."""
from bisect import bisect_left
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import random
import sys
import time

import score120 as score
from verify120 import m, checked, require, read, s, stats, MS
from phase_return_snapshot import Snapshot
from live120 import pack, parse
from parallel109 import encode

MODES={'zero':0,'ten':10,'quarter':25,'fifty':50,'slow':150,'full10':10,'full50':50,'chain':10}
BASE=('agree','renew','cadence')
FILES=('snap120.py','SNAP120.md','../../experiments/article2-attack-state-lab-v02/phase_return_snapshot.py')
HERE=m.HERE


def masks():
    one=random.Random(1205026)
    series=random.Random(1205027)
    while True:
        skip=[series.random()<.1 for _ in range(2)]
        rows=[]
        for _ in range(477):
            rows.append(([one.random()<.1 for _ in range(2)],list(skip)))
            for j in range(2):
                if series.random()<(1/5 if skip[j] else 1/45):
                    skip[j]=not skip[j]
        yield rows


def lanes(record):
    # Role labels are used solely to group the registered sources. Every aggregate
    # must be unchanged if the two parts and their transport masks are swapped.
    local={}
    for c in sorted(record['clients'],key=lambda x:x['time_s']):
        local.setdefault(c['actor'],[]).append([round(c['time_s']*1e9),c['status']])
    require(len(local) in (1,2),'source count')
    return list(local.values())+[[]]*(2-len(local))


def source(prefix,t):
    count=bisect_left(prefix,[t])
    return dict(count=count,tail=prefix[max(0,count-4):count])


def make(slots,cut,drop):
    frame={}
    for name,d in MODES.items():
        limit=cut-d*MS
        mask=[False,False] if name.startswith('full') else drop[int(name=='chain')]
        frame[name]=dict(until=limit,parts=[None if mask[j] else source(stream,limit)
                                             for j,stream in enumerate(slots)])
    return frame


def audit_row(frame,at,delay,proposal,ok):
    """Independent last-four predicate over one message. No continuity state."""
    limit=at-delay*MS
    require(frame['until']==limit,'stale')
    if not ok or any(p is None or not p['tail'] or p['tail'][-1][0]<limit-1200*MS
                     for p in frame['parts']):
        return proposal
    a,b=(p['tail'] for p in frame['parts'])
    hot=gap=False
    for v,w in ((a,b),(b,a)):
        if len(v)<4 or v[0][0]<limit-1200*MS or any(k!=200 for _,k in v):
            continue
        gaps=[y[0]-x[0] for x,y in zip(v,v[1:])]
        if min(gaps)<25*MS or max(gaps)>200*MS:
            continue
        rem=limit-v[-1][0]
        hot |= 0<rem<=100*MS
        gap |= 150*MS<=rem<=250*MS and sum(gaps)<2*rem and w[-1][0]>v[-1][0]
    if hot and proposal==0:
        return 6
    if not hot and gap and proposal in (3,6):
        return 0
    return proposal


def process(row,answers,raw,loss,previous=None):
    slots=lanes(row)
    engines={k:Snapshot(d*MS) for k,d in MODES.items()}
    codes={k:[] for k in MODES}
    extra=[]
    signs=sha256()
    metrics=Counter()
    for i,mask in enumerate(loss):
        t=i+4
        cut=t*m.STEP
        original=answers['renew'][i][4]
        state='observed' if raw[i][6] else 'empty_window'
        begin=time.perf_counter_ns()
        payload=pack(make(slots,cut,mask))
        frame=parse(payload)
        response={name:obj.apply(('s','t'),t,frame[name],original,state,t==480)
                  for name,obj in engines.items()}
        reply=parse(pack(response))
        cost=time.perf_counter_ns()-begin
        require(reply==response and cost>0,'output')
        extra.append(cost)
        signs.update(payload)
        signs.update(pack(response))
        metrics['missing']+=any(mask[0])
        metrics['series_missing']+=any(mask[1])
        for name,value in response.items():
            require(value==audit_row(frame[name],cut,MODES[name],original,raw[i][6]),'gap or predicate')
            codes[name].append(value)
        require(response['full50']==answers['cadence'][i][4],'full feed differs')
    require(all(not e.entries for e in engines.values()),'history')
    if previous is not None:
        require(previous[0]==signs.hexdigest(),'changed reply or source')
        extra=s.p.decode(previous[1])
    require(len(extra)==len(raw)==477 and all(type(z) is int and z>0 for z in extra),'times')
    # The additional stage starts after the original complete measured cycle.
    updated=[[r[1]+z,r[1]+z,*r[2:]] for r,z in zip(raw,extra,strict=True)]
    _,times,_=s.timed([r[:6] for r in updated])
    calls={}
    for name in (*BASE,*MODES):
        seq=[]
        for i in range(len(times)):
            if name in BASE:
                start,_,_,off,q=answers[name][i]
            else:
                start,off,q=(i+4)*m.STEP,0,codes[name][i]
            j=i+off
            seq.append((start,times[j],s.old.guarded(q,start,times[j],j==476),off,q))
        calls[name]=seq
    return (row,calls,updated),[signs.hexdigest(),encode(extra)],metrics,extra


def run(folder,mode,write):
    trace=HERE/(mode+'120_snaptrace.json')
    require(not write or not trace.exists(),'saved clock')
    pins={f:m.sha(HERE/f) for f in (*FILES,mode+'120_trace.json',mode+'120_result.json')}
    old=None if write else read(mode+'120_snaptrace')
    require(old is None or old['files']==pins and len(old['runs'])==216,'input binding')
    group,meta=checked(folder,mode)
    require(meta==read(mode+'120_result')['meta'],'original')
    fresh=[]
    records=[]
    totals=Counter()
    timing=[]
    for i,((r,answers,raw),loss) in enumerate(zip(group,masks())):
        combined,clock,count,times=process(r,answers,raw,loss,None if write else old['runs'][i])
        fresh.append(combined)
        records.append(clock)
        totals.update(count)
        timing.extend(times)
    require(len(fresh)==216 and len(timing)==103032,'coverage')
    if write:
        with trace.open('xb') as f:
            f.write(pack(dict(files=pins,runs=records)))
    names=(*BASE,*MODES)
    exposure=score.risk.aggregate(fresh,names)['total']
    result=score.evaluate(fresh,names,0,exposure)
    require(result['cadence']==result['full50'] and exposure['cadence']==exposure['full50'],'baseline')
    timing.sort()
    n=len(timing)
    return dict(mode=mode,retrospective=True,counts=totals,extra_ns=dict(
                center=timing[n//2-1:n//2+1],p95=timing[(95*n-1)//100],maximum=max(timing)),
                trace=m.sha(trace),results=result,exposure=exposure,
                gate=score.gate(dict(result,cadence=result['ten']),dict(exposure,cadence=exposure['ten'])))


if __name__=='__main__':
    folder,mode,*args=sys.argv[1:]
    require(args in ([],['--write']),'arguments')
    with localcontext() as ctx:
        ctx.prec=60
        output=run(Path(folder),mode,bool(args))
    stats.write(mode+'120_snap',output,args)
    print(mode,output['gate'],output['results']['ten']['from_three'][0])
