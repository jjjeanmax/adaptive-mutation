"""431. Grade received service observations. Only aggregate counters leave memory."""
from collections import Counter, defaultdict, deque

import audit431
import retire431
import score429
from score429 import pair428, check, require, BOUND, inside, shared

NAMES = ('clean','hole','type','prior','carry','service')
MODES = ('full','loss','overlap')


def calls(row,actual,out):
    queues = defaultdict(deque)
    by_sent = {}
    for side,jobs in enumerate(row['jobs']):
        i = 0
        for job in jobs:
            for rank, (ticket,route,sent,*_) in enumerate(job['calls']):
                event = actual[side][i]
                i += 1
                require(event.sent==sent and event.route==route)
                key,index,op,begin,issued,groups,code,completed = row['monitor'][ticket]
                if sent>=row['stop']:
                    continue
                q = row['truth'][event.idx][1] if side else 0
                end = inside(row,event.idx) if side else row['stop']
                limit = min(sent+BOUND,end,event.process)
                # Same conservative cutoff after *all* arms for like-for-like comparisons.
                ready = event.ready<limit
                if side:
                    require(sent not in by_sent)
                    by_sent[sent] = (issued,groups,row['readings'][ticket][2])
                    if not q:
                        continue
                else:
                    queues[route].append((groups,ready))
                twin = queues[route].popleft() if side and queues[route] else None
                cohort = 'episode' if side else 'routine'
                out['time/'+cohort].update(n=1,live_ns=issued-begin,shadow_ns=event.ready-issued,
                    pre=int(issued<event.process),live_own=int(issued<limit),ready=int(ready),
                    before_250=int(issued<sent+BOUND))
                for k,variants in enumerate(groups):
                    base = variants[1]
                    for z,(name,m) in enumerate(zip(NAMES,variants,strict=True)):
                        tag = MODES[k]+'/'+name
                        correct = m==1<<q
                        bad = m is not None and not m&(1<<q)
                        prev_bad = base is not None and not base&(1<<q)
                        info = dict(n=1,exact=int(correct),own=int(ready and correct),
                                    excluded=int(bad),missing=int(m is None),unknown=int(m==63),
                                    new_excl=int(bad and not prev_bad),repaired=int(prev_bad and not bad and m is not None),
                                    gained=int(correct and base!=m),lost=int(not correct and base==1<<q))
                        out[f'{cohort}/{tag}'].update(info)
                        if (i-1)%16==9:
                            out[f'hidden/{cohort}/{tag}'].update(info)
                        if rank and (i-2)%16==9:
                            out[f'after/{cohort}/{tag}'].update(info)
                        if side:
                            out[f'call/{tag}/q{q}'].update(info)
                        if twin:
                            other = twin[0][k][z]
                            hit = correct and other==1
                            ref = twin[0][k][1]
                            was = base==1<<q and ref==1
                            wrong = bad or (other is not None and not other&1)
                            prev_wrong = prev_bad or (ref is not None and not ref&1)
                            out[f'pair/{tag}/q{q}'].update(n=1,exact=int(hit),
                                own=int(hit and ready and twin[1]),
                                excluded=int(wrong),missing=int(m is None or other is None),
                                new_excl=int(wrong and not prev_wrong),
                                gained=int(hit and not was),lost=int(was and not hit))
    return by_sent


def compare(b,d,l,c,reset,order,runs,source,table):
    row,ref = runs['T'],runs['A']
    out = defaultdict(Counter)
    n = audit431.audit(row,(source,table))
    a = audit431.audit(ref,None)
    require(not ref['retired'])
    out['audit'].update(tickets=n,control=a,positions=18*n)
    retire431.audit(row,out)
    baseline = score429.compare(b,d,l,c,reset,order,runs,source,table)
    actual,control = check(row,(source,table)),check(ref,None)
    pairs = pair428.audit(runs,actual,control)
    seen = calls(row,actual,out)
    first = {}
    for e in actual[1]:
        if e.sent<row['stop']:
            first.setdefault(e.idx,e)
    for j,(start,q,reason) in enumerate(row['truth']):
        if not j or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event = first.get(j)
        full,twin,why = pairs[event.sent] if event else (None,None,'silent')
        def grade(mask,at,partner=full):
            e = event._replace(placed=at,estimates=(mask,)) if event else None
            return shared.evaluate(e,partner,q,deadline,row['origin'],ref['origin'],0)
        if event:
            issued,groups,received = seen[event.sent]
            ready = event.ready
            service = groups[0][-1]
            old = min(received,event.ready)
        else:
            issued = ready = old = service = None
            groups = ((None,)*6,)*3
        live = grade(service,issued)
        fast = grade(service,old)
        bound = grade(service,event.sent if event else None)
        out[f'live/q{q}'].update(**live,instant=bound['possible_strict'],
            local_strict=grade(service,issued,twin)['strict'],preclient=fast['strict'],
            delayed=int(fast['strict']>live['strict']),sooner=int(live['strict']>fast['strict']),
            no_call=int(event is None))
        for mode,variants in zip(MODES,groups,strict=True):
            prev = grade(variants[1],ready)
            for name,m in zip(NAMES,variants,strict=True):
                v = grade(m,ready)
                require(v['strict']<=bound['possible_strict'])
                out[f'{mode}/{name}/q{q}'].update(**v,gained=int(v['strict']>prev['strict']),
                    lost=int(v['strict']<prev['strict']),new_excl=int(v['excluded']>prev['excluded']),
                    repaired=int(v['excluded']<prev['excluded'] and m is not None))
    for q in range(6):
        label=f'q{q}'
        for tag in ('context','context_loss'):
            key = tag+'/'+label
            out[key].update(baseline.get(key,{}))
            require(out[key]['n']==out['live/'+label]['n'])
        for mode in MODES:
            require(out[mode+'/service/'+label]['strict']<=out['live/'+label]['strict'])
    return dict(out)


def score(records,source,table):
    blocks=[]
    for b,d,l,c,reset,order,runs in records:
        counts=compare(b,d,l,c,reset,order,runs,source,table)
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,reset=reset,order=order,counts=counts))
    return dict(blocks=blocks)
