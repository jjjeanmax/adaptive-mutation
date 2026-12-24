"""Score one replay after independent time reconstruction for each 18-second stream."""
from bisect import bisect_left,bisect_right
from collections import Counter,defaultdict
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import oldmeasure122 as o
from oldmeasure122 import STOP, TICKS, STEP, RULES, require, HERE, z, sha
from family122 import differences
from stale117 import visible,DUE

GRID=tuple(k*STEP+STEP//2 for k in TICKS[:-1])
CLOCKS=('request','receipt','application')


def reconstruct(saved,messages):
    sign,packed,elapsed=saved
    codes=o.decode(packed)
    clock=o.decode(elapsed)
    require(len(clock)==len(codes)==len(TICKS) and all(type(t) is int and t>0 for t in clock),'length')
    free=0
    digest=sha256()
    timeline=[]
    for tick,entry,choices,cost in zip(TICKS,messages,codes,clock,strict=True):
        header=entry[0]
        require(header['tick']==tick and choices[3] in (6,choices[1])
                and choices[5] in (choices[4],choices[3]),'codes')
        reply=[header['session'],header['task'],tick,*choices]
        o.check(reply,header)
        digest.update(o.pack(entry))
        digest.update(o.pack(reply))
        t=tick*STEP
        free=max(t,free)+cost
        timeline.append((t,free,choices))
    require(digest.hexdigest()==sign,'message seal')
    return timeline,clock


def counts():
    return {name:[[Counter() for q in range(6)] for i in range(4)] for name in CLOCKS}


def outcome(q,truth,timely):
    return 'uncertain' if q==6 else 'wrong' if q!=truth else 'correct' if timely else 'late'


def account(ref,calls,group,transitions):
    ts,qs=ref
    require(0<=ts[0]<4*STEP and len(calls)==len(TICKS),'reference')
    hit=set()
    for i,(cut,at,q) in enumerate(calls):
        j=bisect_left(ts,cut)-1
        limit=min(ts[j+1],STOP) if j+1<len(ts) else STOP
        ready=at<=cut+DUE
        group['request'][i%4][qs[j]][outcome(q,qs[j],ready and at<limit)]+=1
        if at>=STOP:
            continue
        k=bisect_right(ts,at)-1
        group['receipt'][i%4][qs[k]][outcome(q,qs[k],ready)]+=1
        if k and q==qs[k] and ts[k]<cut and at<cut+DUE and at-ts[k]<=DUE:
            hit.add(k)
    for i in range(1,len(qs)):
        if ts[i]<STOP:
            for tag in ('all','q'+str(qs[i-1])+'_q'+str(qs[i])):
                transitions[tag].update(n=1,timely=int(i in hit))
    totals=Counter()
    for i,(at,item) in enumerate(zip(GRID,visible(calls,GRID),strict=True)):
        j=bisect_right(ts,at)-1
        state='absent' if not item else outcome(item[2],qs[j],True)
        group['application'][i%4][qs[j]][state]+=1
        totals[state]+=1
        if j and at-ts[j]<DUE:
            transitions['early'][state]+=1
    return totals


def describe(groups):
    out={}
    for clock,table in groups.items():
        phases=[sum((lane[q] for lane in table),Counter()) for q in range(6)]
        failed=[]
        for q in range(6):
            for i,lane in enumerate(table):
                c=lane[q]
                n=c.total()
                if not n or 5*c['correct']<4*n or 20*c['wrong']>n:
                    failed.append([q,i,n,c['correct'],c['wrong']])
        out[clock]=dict(cells=table,phase=phases,total=sum(phases,Counter()),failed=failed,
                        passed=sorted(set(range(6))-{v[0] for v in failed}))
    out['all_passed']=sorted(set.intersection(*(set(out[c]['passed']) for c in CLOCKS)))
    return out


def evaluate(root,mode):
    path=HERE/(mode+'122_earlier.json')
    pin=sha(path)
    trace=z.read(path.stem)
    require(trace['mode']==mode and trace['archive']==o.earlier.PIN and trace['files']==o.pins()
            and trace['names']==list(RULES),'source')
    records=o.earlier.read(root)
    ready=[]
    cost=[]
    for row,stream in zip(trace['runs'],o.streams(records,mode),strict=True):
        data,times=reconstruct(row,stream)
        ready.append(data)
        cost.extend(times)
    require(len(cost)==25704 and sha(path)==pin,'clock or coverage')
    distinct=o.earlier.verify(records,root)
    groups={k:counts() for k in RULES}
    transitions={k:defaultdict(Counter) for k in RULES}
    family=defaultdict(set)
    totals={k:defaultdict(Counter) for k in RULES}
    alarms=Counter()
    cost.sort()
    delays=[]
    for record,series in zip(records,ready,strict=True):
        family[record['family']].add(record['mode'])
        ref=z.stats.reference(record)
        delays.extend(at-t for t,at,_ in series)
        for pos,k in enumerate(RULES):
            calls=[(t,at,row[pos]) for t,at,row in series]
            if record['scenario']==0 and any(q not in (0,6) for _,_,q in calls):
                alarms[k]+=1
            totals[k][record['family']].update(account(ref,calls,groups[k],transitions[k]))
    require(len(family)==36 and all(v=={'mutated','static'} for v in family.values()),'paired streams')
    results={}
    for k in RULES:
        v=describe(groups[k])
        v['transitions']=dict(transitions[k])
        v['families_vs_ten']=differences(tuple(totals[k][i][x]-totals['ten'][i][x]
                                              for x in ('correct','wrong')) for i in family)
        v['alarms']=alarms[k]
        require(v['request']['total'].total()==25704 and
                v['application']['total'].total()==25632 and
                v['receipt']['total'].total()==sum(at<STOP for series in ready for _,at,_ in series),
                'time denominator')
        results[k]=v
    n=len(cost)
    return dict(archive=trace['archive'],trace=pin,mode=mode,distinct=distinct,results=results,
                processing_ns=dict(n=n,median=cost[n//2-1:n//2+1],p95=cost[(95*n-1)//100],
                                   maximum=max(cost),max_with_queue=max(delays),late=sum(t>DUE for t in delays)))


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        output=evaluate(Path(root),mode)
    z.stats.write(mode+'122_older_result',output,flags)
    print(mode,output['processing_ns'])
