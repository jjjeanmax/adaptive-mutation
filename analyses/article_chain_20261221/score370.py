"""Paired scoring of event-driven state updates and separate request checks."""
from bisect import bisect_right
from collections import Counter, defaultdict
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import score369b as old
from calibration369 import require,a,cases

ARMS = ('narrow','guarded','guarded_loss')
ALL = ('placed','placed_loss') + ARMS


def expected(items, used, offset):
    """Independent derivation from completed calls, before consulting truth."""
    if used or not items:
        return (None,)*3
    op,code,forecasts = items[-1]
    if op != 'O' or code != 200:
        return (None,)*3
    failed = len(items)>1 and items[-2][:2] == ('O',401)
    known = all((i+13)%32>=4 for i in (offset+len(items)-2,offset+len(items)-1))
    found = forecasts[2]==4
    return (8 if found else None, 8 if found and failed else None,
            8 if forecasts[3]==4 and known and failed else None)


def pauses(row, active, groups, amb):
    timeline = [t for t,q,reason in row['truth']]
    pending = defaultdict(dict)
    for side,jobs in enumerate(row['jobs']):
        offset = 0
        for job in jobs:
            calls = job['calls']
            items = []
            for _,(role,verb,path),_,_,_,code,forecasts in calls:
                items.append((a.operation((role,verb,None,path)),code,forecasts))
            last,prev = -1,job['opened']
            for rank,entered,signals,at in job['pauses']:
                require(last<=rank<=len(items) and 0<=rank and prev<=entered<=at<=job['closed'])
                if rank:
                    require(calls[rank-1][4]<=entered)
                if rank<len(items):
                    require(at<=calls[rank][2])
                used = rank==last
                require(signals==(expected(items[:rank],used,offset) if active else ()))
                last,prev = rank,at
                if not active:
                    continue
                if at>=row['stop'] or at<row['origin']:
                    groups['wait/outside/all'].update(n=1,issued=sum(x is not None for x in signals))
                    continue
                idx = bisect_right(timeline,at)-1
                require(idx>=0)
                start,label,_ = row['truth'][idx]
                q = label if side else 0
                kind = 'routine' if not side else 'preparation' if not q else 'incident'
                changed = bool(side and rank and calls[rank-1][2]<start)
                key = (used, tuple((op,status,mask[2]) for op,status,mask in items[max(0,rank-2):rank]))
                amb[key][q]+=1
                for arm,mask in zip(ARMS,signals):
                    issued = mask is not None
                    values = dict(n=1,issued=int(issued),changed=int(changed),
                        without_change=int(issued and not changed),exact=int(mask==1<<q),
                        excluded=int(issued and not mask & (1<<q)),
                        twin_q0_excluded=int(issued and not mask & 1))
                    for tag in ('all',kind,'q'+str(q)):
                        groups[arm+'/wait/'+tag].update(values)
                    if issued and side and idx>0 and start<=entered<=at<min(start+old.BOUND,old.inside(row,idx)):
                        pending[idx].setdefault(arm,(at,mask))
            offset += len(items)
    return pending


def evaluate(event,control,q,deadline,origin,c0,col,signal=None):
    if signal and (event is None or signal[0]<event.sent) and signal[0]<deadline:
        at,mask = signal
        early = 1
    elif event:
        at,mask = event.placed,event.estimates[col]
        early = 0
    else:
        at,mask,early = None,None,0
    paired = control is not None and event is not None
    local = at is not None and at<deadline and (not event or at<event.process)
    absolute = paired and at-origin<control.process-c0
    relative = paired and at-event.sent<control.process-control.sent
    exact = mask==1<<q
    excluded = mask is not None and not mask & (1<<q)
    return dict(n=1,missing=int(mask is None),early=early,exact=int(exact),excluded=int(excluded),
        possible=int(local),own=int(local and exact),common=int(paired),
        absolute=int(local and exact and absolute),relative=int(local and exact and relative),
        strict=int(local and exact and absolute and relative),possible_strict=int(local and absolute and relative),
        timely_excluded=int(local and excluded))


def archive_stress(records):
    counts = defaultdict(Counter)
    for (name,group,per),(ref,kind,_,_,lines) in zip(records,cases(True),strict=True):
        require((ref,kind)==(name,group))
        for side,(line,labels) in enumerate(zip(per,lines,strict=True)):
            prev = None
            for (op,status,mask,signals),q in zip(line,labels,strict=True):
                trigger = op=='O' and status==200 and mask==4
                require(signals==(8 if trigger else None,8 if trigger and prev==('O',401) else None))
                prior = prev
                prev = op,status
                if side:
                    continue
                require(q==0)
                if op=='O' and status==200:
                    for tag in (name,'all'):
                        counts[tag].update(n=1,after_401=int(prior==('O',401)),
                            narrow_false=int(signals[0] is not None),guarded_false=int(signals[1] is not None))
    return dict(counts)


def compare(b,level,pair,source,table,amb):
    row,ref = pair['1'],pair['0']
    actual = old.check(row,(source,table))
    control = old.check(ref,None)
    local = defaultdict(Counter)
    pending = pauses(row,True,local,amb)
    pauses(ref,False,None,None)
    for side in range(2):
        prefix = True
        first = {}
        calls = [e for e in actual[side] if e.sent<row['stop']]
        ctrl = [e for e in control[side] if e.sent<ref['stop']]
        for i,event in enumerate(calls):
            idx = event.idx
            q = row['truth'][idx][1] if side else 0
            kind = 'routine' if not side else 'preparation' if not q else 'incident'
            match = ctrl[i] if prefix and i<len(ctrl) and event.route==ctrl[i].route else None
            prefix = match is not None and event.status==match.status
            first.setdefault(idx,(event,match))
            limit = min(event.sent+old.BOUND,old.inside(row,idx) if side else row['stop'])
            for col,arm in enumerate(ALL[:2],2):
                v = evaluate(event,match,q,limit,row['origin'],ref['origin'],col)
                for tag in ('all',kind,'q'+str(q)):
                    local[arm+'/op/'+tag].update(v)
        if not side:
            continue
        for idx,(start,q,reason) in enumerate(row['truth']):
            if not idx or start>=row['stop']:
                continue
            limit = min(start+old.BOUND,old.inside(row,idx))
            event,match = first.get(idx,(None,None))
            for arm in ALL:
                col = 3 if arm.endswith('loss') else 2
                signal = pending[idx].get(arm)
                v = evaluate(event,match,q,limit,row['origin'],ref['origin'],col,signal)
                for tag in ('all','q'+str(q)):
                    local[arm+'/first/'+tag].update(v)
    return dict(mode=('fast','slow')[b],level=level,counts=dict(local))


def score(records,source,table,archive):
    doc = old.score(records,source,table)
    groups = defaultdict(Counter)
    amb = defaultdict(Counter)
    blocks = [compare(b,level,pair,source,table,amb) for b,level,pair in records]
    for base,row in zip(doc['blocks'],blocks,strict=True):
        for key,val in row['counts'].items():
            groups[row['mode']+'/'+key].update(val)
            arm,scope,tag = key.split('/')
            if arm.startswith('placed'):
                prev = ('no_status' if arm.endswith('loss') else 'fresh')+'/'+scope+'/'+tag
                ref = base['counts'][prev]
                for metric in ('n','excluded','exact','missing'):
                    require(ref[metric]==val[metric])
                for metric in ('own','strict'):
                    require(ref[metric]<=val[metric])
    # Best retrospective one-label classification on these short keys.
    counts = Counter()
    collisions = defaultdict(Counter)
    for key,v in amb.items():
        counts.update(keys=1,n=sum(v.values()),best=max(v.values()),mixed=int(len(v)>1))
        if len(v)>1:
            signature = '/'.join(str(k) for k in sorted(v))
            collisions[signature].update(v)
    doc.update(monitor=dict(groups=dict(groups),blocks=blocks),archives=archive_stress(archive),
               wait_bound=counts,collisions=dict(collisions))
    return doc
