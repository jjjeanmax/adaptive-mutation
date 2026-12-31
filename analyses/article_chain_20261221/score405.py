"""Audit after the sealed paired run. Reference labels do not enter the estimator."""
from bisect import bisect_right
from collections import Counter, defaultdict

import score370 as shared
from score369b import BOUND, check, inside
from calibration369 import require, a
from score394 import signals
from phase_completion_edges import Tail

ARMS = ("base","common","version","suffix","stale","open")
BOTH = ARMS + tuple(s+"_loss" for s in ARMS)
DELAYS = (0,30,250)


def independently_due(groups,bound):
    """Derive a lower bound from completed batches without using AttemptWindow."""
    first=None
    for i,(batch,woke) in enumerate(groups):
        if not i:
            if not batch or batch[0][:2] not in (('G',None),('G',200)):
                return False
            batch=batch[1:]
        if not batch or batch[0][0] not in ('D','C','X'):
            return False
        if not (len(batch)==1 or len(batch)==2 and batch[1][0]=='G'):
            return False
        if first is None:
            first=batch[0][2]
        status=batch[0][1]
        if len(batch)==1:
            if status==409:
                return False
            continue
        if status in (None,409):
            first=None
        elif status!=0 and woke is not None and woke-first>=bound+1000:
            return True
    return False


def receive(row, groups, dwell):
    stamps = [t for t,q,why in row['truth']]
    pending = defaultdict(dict)
    inbox = {(t,i):(r,h,issue,at) for t,i,r,h,issue,at in row['receipts']}
    require(len(inbox)==len(row['receipts']))
    tokens=set()
    bound=(176_000_000,616_000_000)[dwell]
    for side,jobs in enumerate(row['jobs']):
        offset=0
        openings=0
        for job in jobs:
            token=job['token']
            require(token not in tokens)
            tokens.add(token)
            models=(Tail(),Tail())
            prefixes=([],[])
            delivered=set()
            prior=None
            n=0
            combined=zip(job['pauses'],job['gate'],job['messages'],strict=True)
            for i,(pause,gate,message) in enumerate(combined):
                rank,_,guard,_=pause
                entered,options,_,finished,wake=gate
                batches=([],[])
                while n<rank:
                    _,(s,m,p),_,_,back,status,_=job['calls'][n]
                    op=a.operation((s,m,None,p))
                    if op=='O':
                        openings+=1
                    for k,model in enumerate(models):
                        code=None if k and (offset+n+13)%32<4 else status
                        model.response(op,code,job['edges'][n],back)
                        batches[k].append((op,code,job['edges'][n]))
                    n+=1
                t,number,r,parts,issue=message
                require((t,number,r)==(token,i,rank) and finished<=issue<=wake)
                for k,model in enumerate(models):
                    p=options[k]
                    base=guard[k+1] or (4 if p and p.due else None)
                    h=model.wait(entered)
                    model.resume(wake)
                    base=base or h.bounded
                    if rank:
                        prefixes[k].append((batches[k],prior))
                    suffix=independently_due(prefixes[k],bound)
                    def enough(u):
                        return p is not None and p.lower is not None and p.lower>=u+1000
                    extra=(False,enough(616_000_000),enough(bound),suffix,enough(176_000_000),suffix)
                    for name,val,actual in zip(ARMS,extra,parts[k],strict=True):
                        expected=base or (4 if val else None)
                        if expected==4:
                            if (k,name) in delivered:
                                expected=None
                            else:
                                delivered.add((k,name))
                                if name=='open' and not base:
                                    expected=5
                        require(expected==actual)
                prior=wake
                if not any(any(z) for z in parts):
                    continue
                rank2,hints,issued,at=inbox.pop((token,i))
                require((rank2,hints,issued)==(rank,parts,issue) and issue<=at)
                groups['delivery'].update(n=1,late=int(at>=wake),routine=int(not side))
                for arm,mask in zip(BOTH,parts[0]+parts[1],strict=True):
                    if mask is None:
                        continue
                    j=bisect_right(stamps,issue)-1
                    if j<0 or issue>=row['stop']:
                        groups['outside/'+arm].update(n=1)
                        continue
                    start,label,_=row['truth'][j]
                    q=label if side else 0
                    valid=start<=entered and at<min(wake,row['stop'],inside(row,j))
                    target=mask.bit_length()-1
                    audit=dict(n=1,routine=int(not side),exact=int(mask==1<<q),
                               excluded=int(not mask & (1<<q)),late=int(at>=wake),
                               usable=int(valid),twin_excluded=int(not mask&1),
                               premature=int(target==2 and q==1),cold=int(not openings))
                    groups['issued/'+arm+'/q'+str(target)].update(audit)
                    if side and j and valid:
                        for delay in DELAYS:
                            end=at+delay*1_000_000
                            if end<min(wake,inside(row,j),start+BOUND):
                                pending[j].setdefault((arm,delay),(end,mask))
            offset+=len(job['calls'])
    require(not inbox)
    return pending


def compare(b,d,level,pair,source,table):
    row,ref = pair['1'], pair['0']
    actual,control = check(row,(source,table)), check(ref,None)
    local = defaultdict(Counter)
    shared.pauses(row,True,defaultdict(Counter),defaultdict(Counter))
    shared.pauses(ref,False,None,None)
    signals(row,True,defaultdict(Counter))
    added = receive(row,local,d)
    require(not ref['receipts'])
    signals(ref,False,None)
    # First comparable control for the same route and observed prefix.
    first, ok = {}, True
    ctrl = [e for e in control[1] if e.sent<ref['stop']]
    for i,call in enumerate(actual[1]):
        if call.sent>=row['stop']:
            break
        twin = ctrl[i] if ok and i<len(ctrl) and call.route==ctrl[i].route else None
        ok = twin is not None and twin.status==call.status
        first.setdefault(call.idx,(call,twin))

    for j,(start,q,reason) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        if event is not None:
            event = event._replace(placed=event.ready)
        paired = {}
        cold = not any(c.sent<start and a.operation((*c.route[:2],None,c.route[2]))=='O' for c in actual[1])
        for arm in BOTH:
            damaged = arm.endswith('_loss')
            base = "base_loss" if damaged else "base"
            col = 3 if damaged else 2
            for lag in DELAYS:
                sig=added[j].get((arm,lag))
                v=shared.evaluate(event,twin,q,deadline,row['origin'],ref['origin'],col,sig)
                if lag:
                    if q==2:
                        local["lag/"+str(lag)+"/"+arm].update(n=1,strict=v['strict'],own=v['own'],
                                                            excluded=v['excluded'])
                    continue
                tag='q'+str(q)
                local[arm+'/'+tag].update(v)
                if q==2:
                    local[arm+'/cold' if cold else arm+'/warm'].update(v)
                    before=paired.get(base,v)
                    local['delta/'+arm].update(
                        gained=int(v['strict']>before['strict']),
                        lost=int(v['strict']<before['strict']),
                        added_exclusion=int(v['excluded']>before['excluded']),
                        removed_exclusion=int(v['excluded']<before['excluded']))
                paired[arm]=v
    return dict(pace=b,dwell=d,level=level,counts=dict(local))


def score(records,source,table):
    blocks=[compare(b,d,l,pair,source,table) for b,d,l,pair in records]
    totals=defaultdict(lambda:defaultdict(Counter))
    for block in blocks:
        b,d=block['pace'],block['dwell']
        for key,row in block['counts'].items():
            totals['all'][key].update(row)
            if key.endswith('/q2') or key.startswith('delta/'):
                totals[f'cell{b}{d}'][key].update(row)
    # Keep one full set of diagnostics plus per-pair numerators and denominators.
    for block in blocks:
        block['counts']={k:{m:v for m,v in r.items() if m in
                         ('n','strict','own','excluded','premature','possible_strict')}
                         for k,r in block['counts'].items() if k.endswith('/q2')}
    return dict(blocks=blocks,totals=totals)
