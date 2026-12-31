"""Only after a seal, link local estimates to transitions and the paired control."""
from bisect import bisect_right
from collections import Counter, defaultdict

import score370 as shared
from score369b import BOUND, check, inside
from calibration369 import require, a
from phase_request_window376 import Window

ARMS = ("guarded", "direct", "middle", "bounds", "with_q0", "guarded_loss", "bounds_loss")


def independent(ops, ranks, times, wakes, replies, upper):
    """Derive a cue from the raw prefix, without the streaming implementation."""
    i = len(ops) - 1
    if i < 2 or ops[0] != "G" or ops[-1] != "G" or ops[-2] not in "DCX":
        return None
    if any(code in (None, 0, 409) or (op == "G" and code != 200)
           or op not in "GDCX" for op,code in zip(ops, replies, strict=True)):
        return None
    if any(op == "G" and (ops[k-1] not in "DCX" or k in ranks)
           for k,op in enumerate(ops) if k):
        return None
    if any(op in "DCX" and k > 1 and k not in ranks for k,op in enumerate(ops)):
        return None
    lower = None if i == 2 else wakes[i-1] - times[1]
    return (lower, upper)


def signals(row, active, groups):
    stamps = [t for t,q,reason in row["truth"]]
    pending, signs = defaultdict(dict), defaultdict(set)
    for side,jobs in enumerate(row["jobs"]):
        idx = 0
        bounds = [None,None]
        history = Window()
        for job in jobs:
            calls = job["calls"]
            ops = [a.operation((s,m,None,p)) for _,(s,m,p),*_ in calls]
            n = len(ops)
            edges = job["edges"]
            require(len(edges)==n and job["opened"] <= job["retired"] <= job["closed"])
            require(all(job["opened"]<=e<=call[2]<call[4]<=job["retired"]
                        for e,call in zip(edges,calls,strict=True)))
            statuses = [c[5] for c in calls]
            loss = [None if (idx+k+13)%32<4 else z for k,z in enumerate(statuses)]
            codes = statuses,loss
            triggers = {}
            for k,op in enumerate(ops):
                s = history.reply(calls[k][4], op, statuses[k])
                triggers[k+1] = bool(s and s.middle)
            wakes = {}
            # A completed O is usable only after receipt of the past G.
            for old,gate in zip(job["pauses"],job["gate"],strict=True):
                rank,started,continuations,prev = old
                entered, proposals, mid, at, wake = gate
                require(started<=prev<=entered<=at<=wake<=job["retired"])
                require(rank not in wakes and (rank==n or wake<=edges[rank]))
                if active:
                    require(mid==triggers.get(rank,False))
                    for k in (0,1):
                        raw = independent(ops[:rank],wakes,edges,wakes,codes[k][:rank],bounds[k])
                        require(proposals[k]==raw)
                else:
                    require(not proposals and not mid)
                wakes[rank]=wake
                if not active or not row["origin"]<=at<row["stop"]:
                    continue
                j = bisect_right(stamps,at)-1
                require(j>=0)
                start,label,_ = row["truth"][j]
                q = label if side else 0
                cold = bounds[0] is None
                full,lost = proposals
                if full and full.due:
                    gap = full.lower-full.upper
                    require(gap>=1000)
                    groups["sensitivity/assumed_increase"].update(n=1,ten=int(10*gap>=full.upper+10000),
                        quarter=int(4*gap>=full.upper+4000),double=int(gap>=full.upper+1000))
                if full:
                    kind = "cold" if cold else "warm"
                    groups["candidate/"+kind].update(n=1,due=int(full.due),q1=int(q==1),q2=int(q==2))
                groups["opportunities/"+("routine" if not side else "other")].update(n=1)
                for arm,issue in [("direct",full is not None),("middle",mid),
                                  ("bounds",bool(full and full.due)),
                                  ("bounds_loss",bool(lost and lost.due))]:
                    if not issue:
                        continue
                    v = dict(n=1,right=int(q==2),wrong=int(q!=2),premature=int(q==1),
                             routine=int(not side),cold=int(cold),twin_excluded=1,
                             twin_with_q0_excluded=0)
                    groups["issued/"+arm].update(v)
                    if side and q==1:
                        signs[arm].add(j)
                    if side and j and start<=entered and at<min(start+BOUND,inside(row,j)):
                        pending[j].setdefault(arm,(at,4))
                        if arm=="bounds":
                            pending[j].setdefault("with_q0",(at,5))
            # O is first in the new stage. The previous prefix is frozen at the
            # instant before O, irrespective of how O turns out.
            if active and "O" in ops:
                pos = ops.index("O")
                if pos in wakes:
                    for k in (0,1):
                        candidate = independent(ops[:pos],{j for j in wakes if j<pos},
                                                edges,wakes,codes[k][:pos],bounds[k])
                        if candidate is not None:
                            bound = edges[pos-2]-calls[0][4]
                            bounds[k] = min(bounds[k],bound) if bounds[k] is not None else bound
            idx += n
    if not active:
        return pending
    for arm in ("direct","middle","bounds","bounds_loss"):
        groups["issued/"+arm].update(q1_intervals=len(signs[arm]))
    return pending


def compare(b,d,level,pair,source,table):
    row,ref = pair['1'], pair['0']
    actual,control = check(row,(source,table)), check(ref,None)
    local = defaultdict(Counter)
    old = shared.pauses(row,True,defaultdict(Counter),defaultdict(Counter))
    shared.pauses(ref,False,None,None)
    added = signals(row,True,local)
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

    jobs = row['jobs'][1]
    by_call = {}
    seen_open = False
    for job in jobs:
        for ticket,(s,m,p),start,*_ in job['calls']:
            by_call[start] = seen_open
            seen_open = seen_open or a.operation((s,m,None,p)) == "O"
    for j,(start,q,reason) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        if q==0:
            # Release of the previous job is not positive evidence of routine use.
            found = [g for g in jobs if g['opened']<=start<=g['retired']]
            require(len(found)<=1)
            retired = found[0]['closed'] if found else None
            local["release/only"].update(n=1,delivered=int(retired is not None and retired<deadline))
        paired = {}
        for arm in ARMS:
            damaged = arm.endswith('_loss')
            base = "guarded_loss" if damaged else "guarded"
            col = 3 if damaged else 2
            choices = [x for x in (old[j].get(base),added[j].get(arm)) if x is not None]
            signal = min(choices) if choices else None
            v = shared.evaluate(event,twin,q,deadline,row['origin'],ref['origin'],col,signal)
            for tag in ('all','q'+str(q)):
                local[arm+'/'+tag].update(v)
            if q==2:
                kind = 'unseen' if event is None else 'repeat' if by_call[event.sent] else 'first'
                local[arm+'/'+kind].update(v)
            if arm not in ('guarded','guarded_loss'):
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
