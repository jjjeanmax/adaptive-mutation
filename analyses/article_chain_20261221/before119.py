"""Retrospective bounds on pre-existing stream indications. No task starts inferred."""
from bisect import bisect_right
from collections import Counter
from decimal import localcontext
from pathlib import Path
import sys
import matched119 as x
from stale117 import visible

U=x.SCALE
DUE=x.DUE*U


def assess(calls, left, right, begin, phase):
    """Report state strictly before each possible instant in [left,right].

    Also inspect the right limit of every delivery. Expiry is strict, including
    the boundary. All arguments except calls are on the fine decimal clock.
    """
    x.require(0<=left<right and begin<=right and phase in range(6),'time range')
    timed=[(start*U,arrive*U,q) for start,arrive,_,_,q in calls]
    x.require(all(s<=a and q in range(7) for s,a,q in timed),'delivery')
    edges={left,right}
    for s,a,_ in timed:
        edges.update(v for v in (a,s+DUE) if left<=v<=right)
    # First point at a delivery precedes visibility, next point follows it.
    # No time subtraction from a float, not even close to a tie.
    grid=sorted({v for t in edges for v in (t,t+1) if v<=right})
    by_time=sorted(timed,key=lambda a:a[1])
    ptr=0
    newest=None
    states=[]
    for t in grid:
        while ptr<len(by_time) and by_time[ptr][1]<t:
            if newest is None or by_time[ptr][0]>newest[0]:
                newest=by_time[ptr]
            ptr+=1
        if newest is None or t>=newest[0]+DUE:
            states.append('absent')
        else:
            s,a,q=newest
            states.append('unknown' if q==6 else 'wrong' if q!=phase
                          else 'old' if s<=begin else 'fresh')
    # For the last endpoint independently compare with standard visibility.
    # Check just before the endpoint and expire at the endpoint itself.
    check=list(visible([(s//U,a//U,q) for s,a,q in timed],[(right-1)//U]))[0]
    if check and (check[0]+x.DUE)*U<=right:
        check=None
    expect=None if newest is None or newest[0]+DUE<=right else (
        newest[0]//U,newest[1]//U,newest[2])
    x.require(check==expect,'endpoint')
    current=states[-1]
    result={'end_'+k:int(current==k) for k in ('fresh','old','wrong','unknown','absent')}
    for k in range(6):
        result['false_q'+str(k)]=int(current=='wrong' and newest[2]==k)
    result['false_before_transition']=int(current=='wrong' and newest[0]<=begin)
    result.update(constant=int(begin<=left),possible=int('fresh' in states),
                  guaranteed=int(all(z=='fresh' for z in states)),
                  any_match=int(bool(set(states)&{'fresh','old'})))
    return result


def view(row,item,seq):
    event=row['events'][item.event]
    at=x.clock(event['received_s'])
    before=[x.clock(c['time_s']) for c in row['clients'] if c['actor']==item.role
            and x.clock(c['time_s'])<at]
    x.require(before and max(before)<x.clock(event['occurred_s'])<=at,'no prior return')
    times=[x.clock(t['time_s']) for t in row['truth']]
    pos=bisect_right(times,at)-1
    x.require(pos>=0 and row['truth'][pos]['state']==item.phase,'stream state')
    return assess(seq,max(before),at,times[pos],item.phase)


def count(table):
    sides=[Counter(),Counter()]
    pairs=Counter()
    for a,b in table.values():
        sides[0].update(a)
        sides[1].update(b)
        pairs.update({k:a[k]*b[k] for k in a})
    for side in sides:
        x.require(sum(n for k,n in side.items() if k.startswith('end_'))==len(table)
                  and sum(side['false_q'+str(q)] for q in range(6))==side['end_wrong']
                  and side['guaranteed']<=side['constant']
                  and side['guaranteed']<=side['end_fresh']<=side['possible']
                  <=side['any_match']<=len(table),'counts')
    return dict(n=len(table),left=sides[0],right=sides[1],both=pairs)


def run(folder):
    archive=x.read('matched119_result')
    sets={}
    for mode in x.MODES:
        group,meta=x.scoring.checked(folder,mode)
        source=archive['sources'][mode]
        x.require(meta['input_hash']==source['inputs_sha256']
                  and source['trace']==x.sha(x.HERE/(mode+'119_trace.json')),'trace')
        data={q:{k:{} for k in x.METHODS} for q in x.TARGETS}
        for row,calls,_ in group:
            items=x.ref.reads(row)
            for q in x.TARGETS:
                for a,b in x.ref.pairs(items,0,q):
                    uid=(row['run_id'],a.event,b.event)
                    for name,table in data[q].items():
                        x.require(uid not in table,'pair repetition')
                        table[uid]=tuple(view(row,item,calls[name]) for item in (a,b))
        sets[mode]=data
    out={}
    for q in x.TARGETS:
        label='q0_q'+str(q)
        out[label]={}
        for k in x.METHODS:
            a,b=(sets[m][q][k] for m in x.MODES)
            x.require(len(a)==archive['comparisons'][label]['by_mode']['single'][k]['pairs'],'cohort')
            out[label][k]=dict(single=count(a),bursts=count(b),
                joint={key:x.overlap(a,b,key) for key in
                       ('guaranteed','end_fresh','possible','any_match')})
    return dict(retrospective=True,sources=archive['sources'],results=out)


if __name__=='__main__':
    folder,*flags=sys.argv[1:]
    with localcontext() as ctx:
        ctx.prec=60
        result=run(Path(folder))
    x.stats.write('before119_result',result,flags)
    for k,data in result['results'].items():
        print(k,{field:info['both'] for field,info in data['renew']['joint'].items()})
