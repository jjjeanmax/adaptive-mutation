"""Rebuild both channels from source, then verify every delivered decision before scoring."""
from bisect import bisect_left
from collections import Counter, defaultdict
from hashlib import sha256
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import measure120 as m
import score119 as st
from verify114 import clients, packets, LAGS, NANO
from verify119 import rebuild, validate
from live120 import BASE
from score119 import require, read, s, stats

MS=1_000_000


def channel(log,loss):
    by_tick,dropped=clients(log,loss)
    summaries=[]
    # Derive control counts independently of the observer, with strict cutoffs.
    times=sorted(round(c['time_s']*1e9) for c in log)
    disabled=0
    delivered=Counter()
    for cut,batches in zip(NANO,by_tick,strict=True):
        feeds={}
        for name,rows in batches.items():
            boundary=cut-LAGS[name]*MS
            count=bisect_left(times,boundary)
            feeds[name]=dict(rows=rows,until=boundary,count=count)
            delivered[name]+=len(rows)
            require(delivered[name]<=count and (name=='loss' or delivered[name]==count),'return count')
        summaries.append(feeds)
        disabled+=delivered['loss']!=feeds['loss']['count']
    return summaries,dict(delivered,disabled=disabled,omitted=dropped,source=len(log))


def cues(batches,source,relative):
    """Use complete last-four sequences in each prefix, not estimator state."""
    out=[]
    seen=defaultdict(list)
    received=0
    for part in batches:
        rec=part[source]
        for _,when,client,status in rec['rows']:
            seen[client].append((when,status))
            received+=1
        end=rec['until']
        tails=[v[-4:] for v in seen.values() if v[-1][0]>=end-1200*MS]
        hot=gap=False
        if len(tails)==2:
            for a,b in (tails,tails[::-1]):
                if len(a)!=4 or a[0][0]<end-1200*MS or {z[1] for z in a}!={200}:
                    continue
                x,y,z,t=[e[0] for e in a]
                intervals=(y-x,z-y,t-z)
                if min(intervals)<25*MS or max(intervals)>200*MS:
                    continue
                hot |= t<end<=t+100*MS
                gap |= (t+150*MS<=end<=t+250*MS and t<b[-1][0]
                        and (not relative or 2*(end-t)>sum(intervals)))
        out.append((hot,gap,received==rec['count']))
    return out


def alternative(name,proposal,observed,row):
    hot,gap,ok=row
    if not observed or (not ok and name!='unchecked'):
        return proposal
    if hot and not proposal and name!='pause':
        return 6
    if not hot and gap and name!='hold' and proposal in (3,6):
        return 0
    return proposal


def verify_calls(rows,pins,feeds):
    validate(rows)
    require(set(pins)==set(m.RULES) and len(feeds)==len(rows),'participants')
    log,times,_=s.timed([r[:6] for r in rows])
    marks={key:cues(feeds,key,True) for key in LAGS}
    fixed=cues(feeds,'regular',False)
    def selector(log,i,name):
        if name in BASE:
            return st.decide(log,rows,i,name)
        source={'quick':'zero','slow':'slow','unchecked':'loss','checked':'loss'}.get(name,'regular')
        row=(fixed if name=='fixed' else marks[source])[i]
        _,q=st.decide(log,rows,i,'renew')
        return i,alternative(name,q,rows[i][6],row)
    return {name:s.old.replay(log,times,name,pins[name],selector=selector) for name in m.RULES}


def checked(folder,mode):
    trace=read(mode+'120_trace')
    prev=read(mode+'119_trace')
    base=read(mode+'119_verify')
    require(mode in m.CONDITIONS and trace['mode']==mode and
            trace['files']=={k:m.sha(m.HERE/k) for k in m.FILES} and
            base['trace']==m.sha(m.HERE/(mode+'119_trace.json')),'code, schedule or baseline changed')
    offset=m.CONDITIONS.index(mode)
    drop,delay,aux=(random.Random(x+offset) for x in (1192026,1193026,1204026))
    group=[]
    timers=[]
    source=sha256()
    packet_hash=sha256()
    counts=Counter()
    for idx,(r,earlier,run) in enumerate(zip(m.runs(folder,'r06'),prev['runs'],trace['runs'],strict=True)):
        (packets_in,_),_,seal=rebuild(r,earlier,mode,drop,delay)
        require(earlier[:2]==run[:2] and all(earlier[4][k]==run[4][k] for k in BASE),'comparison')
        source.update(seal)
        rows=s.p.decode(run[3])
        validate(rows)
        require([z[2:] for z in rows]==[z[2:] for z in s.p.decode(earlier[3])],'different score')
        feeds,summary=channel(r['clients'],aux)
        counts.update(summary)
        key=packets(idx,packets_in,feeds)
        require(key==run[2],'timeline mismatch')
        packet_hash.update(bytes.fromhex(key))
        calls=verify_calls(rows,run[4],feeds)
        group.append((r,calls,rows))
        timers.extend(row[1] for row in rows)
    require(len(group)==216 and source.hexdigest()==base['inputs_sha256'],'missing data')
    timers.sort()
    n=len(timers)
    return group,dict(input_hash=packet_hash.hexdigest(),original=base['trace'],
                      calls=n,decisions=n*len(m.RULES),client=counts,
                      cycle_ns=dict(central=timers[n//2-1:n//2+1],p95=timers[(95*n-1)//100],
                                    maximum=max(timers),over_step=sum(t>m.STEP for t in timers)))


if __name__=='__main__':
    folder,mode=sys.argv[1:]
    print(checked(Path(folder),mode)[1])
