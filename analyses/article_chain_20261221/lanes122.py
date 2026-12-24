"""Post-score only. Attribute delivered client snapshots without changing a prediction."""
from bisect import bisect_left, bisect_right
from collections import Counter
from decimal import Decimal, localcontext
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
from confusion122 import q,o,old,z,visible,require,DUE

NS=1_000_000_000
TYPES=('both','agent_only','legit_only','neither','incomplete')


def rows(root,mode,archive):
    if archive=='r04':
        name=mode+'122_earlier'
        saved=z.read(name)
        require(z.read(mode+'122_older_result')['trace']==o.sha(o.HERE/(name+'.json'))
                and saved['mode']==mode,'r04 clock')
        records=o.earlier.read(root)
        for record,msg,row in zip(records,o.streams(records,mode),saved['runs'],strict=True):
            data,_=old.reconstruct(row,msg)
            yield record,[(t,a,v[o.RULES.index('fresh')]) for t,a,v in data],[
                (r['events'],packet) for r,packet in msg],old.GRID
    else:
        require(archive=='r06','archive')
        data,_=q.restore(root,mode)
        for (record,calls,_),(same,_,_,messages,_) in zip(q.repeated(data,0),data,strict=True):
            require(record is same,'order')
            yield record,[(t,a,v) for t,a,_,_,v in calls['fresh']],[
                (msg[1],msg[2]) for msg in messages],q.GRID


def index(record):
    # Match the order of the archived packet generator. Do not infer identity
    # by timestamp alone: concurrent responses can have equal timestamps.
    original={}
    for entry in sorted(record['clients'],key=lambda x:x['time_s']):
        role=entry['actor']
        require(role in ('legit','agent'),'role')
        original.setdefault(role,[]).append(Decimal(str(entry['time_s']))*NS)
    return z.lanes(record),original


def exposure(client,packet,start,cut):
    slots,original=client
    deadline=packet['until']
    require(deadline==cut-10_000_000 and len(packet['parts'])==2,'cut')
    fresh=set()
    missing=False
    for i,part in enumerate(packet['parts']):
        if part is None:
            missing=True
            continue
        require(z.source(slots[i],deadline)==part,'packet mismatch')
        if part['count']:
            role=list(original)[i]
            latest=original[role][part['count']-1]
            require(latest<cut,'future client')
            if latest>=start:
                fresh.add(role)
    kind=('incomplete' if missing else 'both' if len(fresh)==2 else
          next(iter(fresh))+'_only' if fresh else 'neither')
    times=original.get('agent',[])
    k=bisect_left(times,start)
    # Retrospective only: did a response exist before the cut, even if not visible?
    status=('in_snapshot' if 'agent' in fresh else 'no_reply' if k==len(times) or times[k]>=cut
            else 'late_window' if times[k]>=deadline else 'masked')
    return kind,status


def delivered(messages,calls):
    last=Decimal(-1)
    for (events,packet),(cut,_,_) in zip(messages,calls,strict=True):
        for event in events:
            stamp=Decimal(str(event['occurred_s']))*NS
            require(0<=stamp<=Decimal(str(event['received_s']))*NS<cut,'late delivery')
            last=max(last,stamp)
        yield last,packet


def trace(record,calls,messages,grid,cells):
    ts,qs=z.stats.reference(record)
    client=index(record)
    prefix=dict(zip((t for t,_,_ in calls),delivered(messages,calls),strict=True))
    require(len(prefix)==len(calls),'duplicate request')
    for use,view in zip(grid,visible(calls,grid),strict=True):
        j=bisect_right(ts,use)-1
        if qs[j] not in (2,5):
            continue
        base=cells[str(qs[j])]
        total=base['all']
        total['n']+=1
        if not view:
            total['absent']+=1
            continue
        cut,at,label=view
        prev=j>0 and label==qs[j-1]
        name=('correct' if qs[j]==label else 'uncertain' if label==6 else
              'previous' if prev else 'other')
        same=bisect_left(ts,cut)-1==j
        early=use-ts[j]<DUE
        total[name]+=1
        if name in ('previous','other'):
            total['wrong']+=1
            total['early']+=int(early)
            total['same_interval']+=int(same)
        if not (early and same):
            continue
        latest,packet=prefix[cut]
        kind,status=exposure(client,packet,ts[j],cut)
        group=base[name]
        group['n']+=1
        group[kind]+=1
        group[status]+=1
        if latest>=ts[j]:
            group['service']+=1
            group['service_'+kind]+=1
            group['service_'+status]+=1


def analyze(root,mode,archive):
    expected=z.read(mode+'122_errors')[archive]['fresh']
    out={p:{k:Counter() for k in ('all','previous','other','correct','uncertain')} for p in ('2','5')}
    for row in rows(root,mode,archive):
        trace(*row,out)
    for p,groups in out.items():
        check=expected[int(p)]
        require(all(groups['all'][k]==check.get(k,0) for k in
                    ('n','wrong','correct','early','previous','same_interval','uncertain','absent')),
                'population')
        for k,r in groups.items():
            if k=='all':
                continue
            for total,prefix in (('n',''),('service','service_')):
                require(r[total]==sum(r[prefix+a] for a in TYPES)==sum(
                    r[prefix+a] for a in ('in_snapshot','no_reply','late_window','masked')),
                    'partition')
    return out


if __name__=='__main__':
    root,mode,*flags=sys.argv[1:]
    require(mode in o.m.MODES,'mode')
    with localcontext() as ctx:
        ctx.prec=60
        result={a:analyze(Path(root),mode,a) for a in ('r04','r06')}
    z.stats.write(mode+'122_lanes',result,flags)
    print(mode,result['r06']['2']['previous'])
