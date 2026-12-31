"""Only after a seal, link local estimates to transitions and the paired control."""
from bisect import bisect_right
from collections import Counter, defaultdict

import score370 as shared
from score369b import BOUND, check, inside
from calibration369 import require, a
from score394 import signals
from phase_completion_edges import Tail

ARMS = ("old", "count", "bounded", "preserve")
BOTH = ARMS + tuple(s+"_loss" for s in ARMS)


def receive(row, groups):
    stamps = [t for t,q,why in row['truth']]
    pending = defaultdict(dict)
    inbox = {(t,i):(r,h,issue,at) for t,i,r,h,issue,at in row['receipts']}
    require(len(inbox)==len(row['receipts']))
    tokens = set()
    for side,jobs in enumerate(row['jobs']):
        offset = 0
        for job in jobs:
            token = job['token']
            require(token not in tokens)
            tokens.add(token)
            models = (Tail(),Tail())
            n = 0
            combined = zip(job['pauses'],job['gate'],job['messages'],strict=True)
            for i,(pause,gate,message) in enumerate(combined):
                rank,_,guard,_ = pause
                entered,options,_,finished,wake = gate
                while n < rank:
                    _,(s,m,p),_,_,back,status,_ = job['calls'][n]
                    for k,model in enumerate(models):
                        code = None if k and (offset+n+13)%32<4 else status
                        model.response(a.operation((s,m,None,p)),code,job['edges'][n],back)
                    n += 1
                t,number,r,parts,issue = message
                require((t,number,r)==(token,i,rank) and finished<=issue<=wake)
                for k,model in enumerate(models):
                    p = options[k]
                    base = guard[k+1] or (4 if p and p.due else None)
                    h = model.wait(entered)
                    model.resume(wake)
                    require(parts[k]==(base,base or h.count,base or h.bounded,
                            base or (1+h.bounded if h.bounded else None)))
                if not any(any(z) for z in parts):
                    continue
                rank2,hints,issued,at = inbox.pop((token,i))
                require((rank2,hints,issued)==(rank,parts,issue) and issue<=at)
                groups['delivery'].update(n=1,late=int(at>=wake),routine=int(not side))
                for arm,mask in zip(BOTH,parts[0]+parts[1],strict=True):
                    if mask is None:
                        continue
                    j = bisect_right(stamps,issue)-1
                    if j<0 or issue>=row['stop']:
                        groups['outside/'+arm].update(n=1)
                        continue
                    start,label,_ = row['truth'][j]
                    q = label if side else 0
                    valid = start<=entered and at<min(wake,row['stop'],inside(row,j))
                    target = mask.bit_length()-1
                    audit = dict(n=1,routine=int(not side),exact=int(mask==1<<q),
                                 excluded=int(not mask & (1<<q)),late=int(at>=wake),
                                 usable=int(valid),twin_excluded=int(not mask&1))
                    groups['issued/'+arm+'/q'+str(target)].update(audit)
                    if side and j and valid and at<start+BOUND:
                        pending[j].setdefault(arm,(at,mask))
            offset += len(job['calls'])
    require(not inbox)
    return pending


def compare(b,d,level,pair,source,table):
    row,ref = pair['1'], pair['0']
    actual,control = check(row,(source,table)), check(ref,None)
    local = defaultdict(Counter)
    shared.pauses(row,True,defaultdict(Counter),defaultdict(Counter))
    shared.pauses(ref,False,None,None)
    signals(row,True,defaultdict(Counter))
    added = receive(row,local)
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
        for arm in BOTH:
            damaged = arm.endswith('_loss')
            base = "old_loss" if damaged else "old"
            col = 3 if damaged else 2
            signal = added[j].get(arm)
            v = shared.evaluate(event,twin,q,deadline,row['origin'],ref['origin'],col,signal)
            for tag in ('all','q'+str(q)):
                local[arm+'/'+tag].update(v)
            if arm != base:
                before = paired[base]
                local["change/"+arm].update(
                    gained=int(v['strict']>before['strict']),
                    lost=int(v['strict']<before['strict']),
                    added_exclusion=int(v['excluded']>before['excluded']),
                    removed_exclusion=int(v['excluded']<before['excluded']))
            paired[arm] = v
    return dict(pace=b,dwell=d,level=level,counts=dict(local))


def score(records,source,table):
    blocks = [compare(b,d,l,pair,source,table) for b,d,l,pair in records]
    totals = defaultdict(lambda:defaultdict(Counter))
    for block in blocks:
        b,d = block['pace'],block['dwell']
        for key,row in block['counts'].items():
            for tag in ("all", "pace"+str(b), "dwell"+str(d), f"cell{b}{d}"):
                totals[tag][key].update(row)
    return dict(blocks=blocks,totals=totals)
