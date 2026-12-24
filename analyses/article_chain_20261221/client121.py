"""Client marks inside the actually applied ten response, not the latest source state."""
from bisect import bisect_left,bisect_right
from collections import Counter
from decimal import localcontext
from hashlib import sha256
from pathlib import Path
import random
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import first121 as a
from first121 import z, require, STEP, GRID, DUE, PROFILE, MODES, server, pack, sha
from phase_return_gap import KEEP

LAG=10_000_000


def sources(record):
    """Match rounded wire stamps to original timestamps. Client role is not a feature."""
    lanes=z.lanes(record)
    by_stamp={}
    for c in record['clients']:
        k=round(c['time_s']*1e9)
        require(k not in by_stamp,'ambiguous client time')
        by_stamp[k]=a.ns(c['time_s'])
    return lanes,by_stamp


def snapshot(streams,mask,cut,start,observed):
    lanes,by_stamp=streams
    boundary=cut-LAG
    frame=z.make(lanes,cut,mask)['ten']
    require(frame['until']==boundary and len(frame['parts'])==2,'snapshot scope')
    counts=[]
    recent=[]
    complete=True
    for lane,omitted,item in zip(lanes,mask[0],frame['parts'],strict=True):
        prefix=bisect_left(lane,[boundary])
        tail=lane[max(0,prefix-4):prefix]
        require(item==(None if omitted else dict(count=prefix,tail=tail)),'client schedule')
        complete &= item is not None
        recent.append(any(t>=boundary-KEEP for t,_ in tail))
        current=[t for t,_ in tail if by_stamp[t]>=start]
        require(all(t<boundary for t,_ in tail) and current==[t for t,_ in tail if t>=start],
                'ambiguous rounded phase boundary')
        counts.append(len(current))
    # A complete two-part packet may contain an empty lane. Ten can apply
    # its specific correction only with recent history on both lanes.
    fresh=complete and any(counts)
    return dict(complete=int(complete),fresh=int(fresh),both_lanes_fresh=int(complete and all(counts)),
                usable=int(fresh and observed and all(recent)),
                lost_fresh=int(not complete and any(counts)),no_fresh_even_complete=int(not any(counts)))


def applied_index(series,view,use):
    cut,arrival,code=view
    i=cut//STEP-4
    require(0<=i<len(series) and cut==(i+4)*STEP and cut<=arrival<=use<cut+DUE,
            'invalid request')
    t,end,_,shift,q=series[i]
    require((t,end,shift,q)==(cut,arrival,0,code)
            and (i+1==len(series) or series[i+1][1]>use),'wrong request for active answer')
    return i


def cell():
    return dict(errors=Counter(),stable=Counter(),changed=Counter())


def account(cells,reference,series,events,streams,loss,raw,use,view):
    if view is None:
        return
    ts,qs=reference
    k=bisect_right(ts,use)-1
    require(k>=0,'unlabelled use')
    start=ts[k]
    q=qs[k]
    if view[2] in (6,q) or use-start>=DUE:
        return
    i=applied_index(series,view,use)
    cut,_,_=view
    same=bisect_left(ts,cut)-1==k
    info=snapshot(streams,loss[i],cut,start,raw[i][6])
    main=bool(a.present(events,start,cut))
    client=bool(info['fresh'])
    require(same or not (main or client),'current interval before change')
    out=Counter(n=1,earlier_grid_cut=int(cut<use-STEP//2),main=int(main),
                both=int(main and client),main_only=int(main and not client),
                client_only=int(client and not main),neither=int(not main and not client),
                client_only_usable=int(not main and info['usable']),
                client_only_if_no_loss=int(not main and info['lost_fresh']),
                neither_even_complete=int(not main and info['no_fresh_even_complete']),**info)
    for name in ('errors','stable' if same else 'changed'):
        cells[q][name].update(out)


def validate(cell,previous):
    require(cell['errors']==cell['stable']+cell['changed'],'interval mismatch')
    for name,c in cell.items():
        v=previous[name]
        require(c['n']==v['n'] and c['main']==v['request']==c['both']+c['main_only']
                and c['client_only']+c['neither']==v['none_at_request'],'first121 link')
        require(c['fresh']==c['both']+c['client_only']<=c['complete']<=c['n']
                and c['usable']<=c['fresh'] and c['client_only_usable']<=c['client_only']
                and c['neither']==c['neither_even_complete']+c['client_only_if_no_loss']
                and c['fresh']+c['lost_fresh']+c['no_fresh_even_complete']==c['n'],
                'client coverage')


def report(root,mode):
    require(mode in MODES and z.MODES['ten']*z.MS==LAG,'mode or lag')
    previous=z.read(mode+'121_first')
    snap=mode+'120_snaptrace'
    trace=z.read(snap)
    sources_pin=(*z.FILES,mode+'120_trace.json',mode+'120_result.json')
    require(previous['snaptrace']==sha(z.HERE/(snap+'.json')) and
            trace['files']=={k:sha(z.HERE/k) for k in sources_pin},'snapshot binding')
    group,meta=z.checked(root,mode)
    require(meta==z.read(mode+'120_result')['meta'] and len(group)==len(trace['runs'])==216,
            'base schedules')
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
        (_,calls,_),_,_,_=z.process(record,answers,raw,loss,times)
        reference=z.stats.reference(record)
        events=a.evidence(e for batch in batches for e in batch)
        streams=sources(record)
        series=calls['ten']
        for use,view in zip(GRID,a.active(series,GRID),strict=True):
            account(cells,reference,series,events,streams,loss,raw,use,view)
    require(previous['main_channel']==digest.hexdigest() and len(unique)==72
            and previous['snaptrace']==sha(z.HERE/(snap+'.json')),'changed inputs')
    combined=cell()
    for current,old in zip(cells,previous['phase'],strict=True):
        validate(current,old)
        for k in current:
            combined[k].update(current[k])
    validate(combined,previous['totals'])
    return dict(mode=mode,retrospective=True,profile=PROFILE,method='ten',lag_ns=LAG,
                first=sha(z.HERE/(mode+'121_first.json')),snaptrace=previous['snaptrace'],
                main_channel=digest.hexdigest(),streams=len(unique),phase=cells,totals=combined)


if __name__=='__main__':
    folder,condition,*flags=sys.argv[1:]
    require(flags in ([],['--write']),'flags')
    with localcontext() as ctx:
        ctx.prec=60
        result=report(Path(folder),condition)
    z.stats.write(condition+'121_client',result,flags)
    print(condition,result['totals']['errors'],flush=True)
