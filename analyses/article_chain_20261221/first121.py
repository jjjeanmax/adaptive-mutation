"""Retrospective timing of main-channel evidence at early ten errors (r06 slow)."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from hashlib import sha256
from pathlib import Path
import random
import sys

sys.path.insert(0,str(Path(__file__).resolve().parent))
import snap120 as z
from verify114 import MODES, server, require, pack, sha
from stale117 import DUE, GRID

PROFILE='slower_agent'
CHANNELS=('auth','flow','http')
STAGES=('request','receipt','use')
STEP=50_000_000


def ns(t):
    return Decimal(str(t))*1_000_000_000


def evidence(events):
    """Sort by receipt. Retain the time of occurrence even for reordered events."""
    result=sorted((ns(e['received_s']),ns(e['occurred_s']),e['source']) for e in events)
    require(all(0<=at<=arr and src in CHANNELS for arr,at,src in result),'event clock')
    return result


def present(records,start,limit):
    # Current phase is a particular interval, not a phase code seen at any time.
    # An arrival exactly at the boundary remains outside the strict prefix.
    lo=bisect_left(records,(start,))
    hi=bisect_left(records,(limit,))
    return {src for _,occurred,src in records[lo:hi] if occurred>=start}


def opportunity(events,original,start,cut,receipt,use):
    require(cut<=receipt<=use<cut+DUE and start<=use<start+DUE,'window')
    result=Counter(n=1)
    previous=False
    for stage,t in zip(STAGES,(cut,receipt,use),strict=True):
        kinds=present(events,start,t)
        require(not previous or kinds,'prefix drift')
        result[stage]+=bool(kinds)
        result['none_at_'+stage]+=not kinds
        for kind in CHANNELS:
            result[stage+'_'+kind]+=kind in kinds
        if not previous and kinds:
            result['first_by_'+stage]+=1
        previous=bool(kinds)
    raw=present(original,start,use)
    require(kinds<=raw,'impaired channel precedes original')
    result['none_even_original']+=not raw
    result['none_after_loss_or_delay']+=bool(raw) and not kinds
    result['only_after_request']+=bool(kinds) and not result['request']
    return result


def active(calls,uses):
    """ten never waits. A delivered abstention replaces previous estimates too."""
    arrivals=[call[1] for call in calls]
    require(all(a<b for a,b in zip(arrivals,arrivals[1:])), 'receipt order')
    for i,(t,a,_,off,q) in enumerate(calls):
        require(t==(i+4)*STEP and a>=t and off==0 and q in range(7),'ten schedule')
    for use in uses:
        k=bisect_right(arrivals,use)-1
        if k<0 or calls[k][0]+DUE<=use:
            yield None
        else:
            cut,arr,_,_,code=calls[k]
            yield cut,arr,code


def cell():
    return dict(all=Counter(),first_250=Counter(),wrong_by_interval=Counter(),
                stable=Counter(),changed=Counter(),errors=Counter())


def account(cells,ref,use,answer,events,original):
    ts,qs=ref
    k=bisect_right(ts,use)-1
    require(k>=0,'unlabelled use')
    first=use-ts[k]<DUE
    dest=cells[qs[k]]
    outcome=('absent' if answer is None else 'uncertain' if answer[2]==6
             else 'correct' if answer[2]==qs[k] else 'wrong')
    dest['all'][outcome]+=1
    if first:
        dest['first_250'][outcome]+=1
    if outcome!='wrong':
        return
    cut,at,_=answer
    i,j=bisect_left(ts,cut)-1,bisect_right(ts,at)-1
    require(0<=i<=j<=k and cut<=at<=use<cut+DUE,'reference order')
    label=('stable','to_receipt','after_receipt','both')[int(i!=j)+2*int(j!=k)]
    dest['wrong_by_interval'][label]+=1
    if not first:
        require(i==k,'expired state')
        return
    seen=opportunity(events,original,ts[k],cut,at,use)
    require(i==k or not seen['request'],'future data')
    dest['stable' if i==k else 'changed'].update(seen)
    dest['errors'].update(seen)


def check(summary,expected):
    require(summary['all']==Counter(expected['all'])
            and summary['first_250']==Counter(expected['first_250'])
            and summary['wrong_by_interval']==Counter(expected['changed']),'120 denominators')
    stable,changed,total=(summary[k] for k in ('stable','changed','errors'))
    require(total==stable+changed and total['n']==summary['first_250']['wrong']
            and not changed['request'],'crossed boundaries')
    for v in (stable,changed,total):
        require(v['request']<=v['receipt']<=v['use']<=v['n']
                and v['request']+v['only_after_request']==v['use']
                and v['none_after_loss_or_delay']+v['none_even_original']==v['none_at_use']
                and sum(v['first_by_'+stage] for stage in STAGES)==v['use']
                and all(v[stage]+v['none_at_'+stage]==v['n'] for stage in STAGES),
                'evidence totals')


def report(root,mode):
    require(mode in MODES,'mode')
    sources=(*z.FILES,mode+'120_trace.json',mode+'120_result.json')
    pin={name:sha(z.HERE/name) for name in sources}
    snap=mode+'120_snaptrace'
    trace=z.read(snap)
    saved=z.read(mode+'120_snap')
    earlier=z.read(mode+'120_residual')
    known=z.read(mode+'119_verify')
    require(pin==trace['files'] and earlier['profile']==PROFILE
            and earlier['trace']==saved['trace']==sha(z.HERE/(snap+'.json')),'clock binding')
    group,meta=z.checked(root,mode)
    require(len(group)==len(trace['runs'])==216 and meta==z.read(mode+'120_result')['meta'],
            'original binding')
    offset=MODES.index(mode)
    drop,delay=(random.Random(x+offset) for x in (1192026,1193026))
    digest=sha256()
    cells=[cell() for _ in range(6)]
    unique=set()
    snapshots=z.masks()
    for (record,answers,raw),times in zip(group,trace['runs'],strict=True):
        loss=next(snapshots)
        batches,_=server(record['events'],mode,drop,delay)
        digest.update(sha256(b''.join(pack(batch) for batch in batches)).digest())
        if record['profile']!=PROFILE:
            continue
        unique.add(record['run_id'])
        # Restore the saved extra times from 120 (no fresh clock enters the score).
        (_,calls,_),_,_,_=z.process(record,answers,raw,loss,times)
        reference=z.stats.reference(record)
        original=evidence(record['events'])
        events=evidence(e for batch in batches for e in batch)
        require(len(calls['ten'])==477,'request coverage')
        for use,view in zip(GRID,active(calls['ten'],GRID),strict=True):
            account(cells,reference,use,view,events,original)
    require(known['inputs_sha256']==digest.hexdigest() and len(unique)==72
            and saved['trace']==sha(z.HERE/(snap+'.json')),'changed inputs')
    combined=cell()
    for q,(actual,expected) in enumerate(zip(cells,earlier['data']['ten'],strict=True)):
        check(actual,expected)
        bench=sum((Counter(c) for p,j,_,c in saved['results']['ten']['grid']['cells']
                   if p==PROFILE and j==q),Counter())
        require(bench==actual['all'],'snapshot mismatch')
        for key in actual:
            combined[key].update(actual[key])
    require(combined['all'].total()==len(unique)*len(GRID)==34272,'grid coverage')
    return dict(mode=mode,retrospective=True,profile=PROFILE,method='ten',
                snaptrace=saved['trace'],main_channel=digest.hexdigest(),streams=len(unique),
                grid_ns=STEP,grid_offset_ns=STEP//2,first_ns=DUE,
                phase=cells,totals=combined)


if __name__=='__main__':
    folder,condition,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with localcontext() as ctx:
        ctx.prec=60
        result=report(Path(folder),condition)
    z.stats.write(condition+'121_first',result,flags)
    print(condition,result['totals'],flush=True)
