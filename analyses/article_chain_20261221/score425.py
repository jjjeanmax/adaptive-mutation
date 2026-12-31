"""Evaluate only after measurement, forecast and label digests are fixed."""
from collections import Counter, defaultdict, deque

import score423
import verify425
from score423 import prev, require, check, shared, inside, BOUND

NAMES = ('current', 'reset', 'stream', 'gap', 'unaware')
FIELDS = ('n','strict','own','exact','excluded','timely_excluded','missing','early',
          'common','gained','lost','new_excl','repaired','unknown','no_request')


def project(row):
    return dict(row, envelopes={t:p for t,(p,_) in row['envelopes'].items()},
                readings={t:(p,s,a) for t,((p,_),s,a) in row['readings'].items()})


def request_stats(row, actual, out):
    # Times measured at the two receivers. One FIFO per exact service route.
    queues = defaultdict(deque)
    by_sent = {}
    for side,jobs in enumerate(row['jobs']):
        i = 0
        for job in jobs:
            for rank,c in enumerate(job['calls']):
                t,route,sent = c[:3]
                event = actual[side][i]
                i += 1
                require(event.sent==sent and event.route==route)
                if sent>=row['stop']:
                    continue
                (payload,short),_,at = row['readings'][t]
                q = row['truth'][event.idx][1] if side else 0
                end = inside(row,event.idx) if side else row['stop']
                when = min(at,event.ready)
                local = when < min(sent+BOUND,end,event.process)
                masks = tuple((payload[1][k][1],*short[k]) for k in range(2))
                if side:
                    require(sent not in by_sent)
                    by_sent[sent] = (masks,when,at)
                # Unknown task purpose is never inferred from this pairing.
                if side and not q:
                    continue
                if not side:
                    queues[route].append((masks,local))
                twin = queues[route].popleft() if side and queues[route] else None
                cohort = 'episode' if side else 'routine'
                for k,variants in enumerate(masks):
                    for z,(name,m) in enumerate(zip(NAMES,variants,strict=True)):
                        tag = name+('_loss' if k else '')
                        prior = variants[0]
                        correct = m==1<<q
                        bad = m is not None and not (m & 1<<q)
                        prev_bad = not (prior & 1<<q)
                        info = dict(n=1,exact=int(correct),own=int(local and correct),
                                    excluded=int(bad),missing=int(m is None),unknown=int(m==63),
                                    new_excl=int(bad and not prev_bad),repaired=int(prev_bad and not bad and m is not None),
                                    gained=int(correct and prior!=m),lost=int(not correct and prior==1<<q))
                        out[f'{cohort}/{tag}'].update(info)
                        if side:
                            out[f'call/{tag}/q{q}'].update(info)
                            out[f"rank/{tag}/{min(rank,3)}"].update(info)
                        if twin:
                            other = twin[0][k][z]
                            hit = correct and other==1
                            out[f'pair/{tag}/q{q}'].update(n=1,exact=int(hit),
                                own=int(hit and local and twin[1]),same=int(other==m and m is not None),
                                excluded=int(bad or (other is not None and not other&1)),
                                missing=int(m is None or other is None))
                        if name=='gap' and rank and any(j%16==9 for j in range(i-1-min(rank,3),i-1)):
                            require(m==63)
                            compressed = variants[-1]
                            out[f'gap_zone/{tag}/q{q}'].update(n=1,
                                avoided=int(not compressed & 1<<q),lost=int(compressed==1<<q))
    return by_sent


def compare(b,d,l,c,rows,source,table,short):
    out = defaultdict(Counter)
    n = verify425.verify(rows['T'],short)
    require(all(v==((),()) for v in rows['A']['envelopes'].values()))
    row,ref = project(rows['T']),project(rows['A'])
    expected = score423.compare(b,d,l,c,{'1':row,'0':ref},source,table,defaultdict(list))
    actual,control = check(row,(source,table)),check(ref,None)
    out['audit'].update(tickets=n,control=len(ref['envelopes']),masks=8*n)
    seen = request_stats(rows['T'],actual,out)
    signals = prev.pauses(row,d,defaultdict(Counter))
    extra = score423.candidates(row,d,defaultdict(Counter),defaultdict(list))
    first, ok = {},True
    ctrl = [e for e in control[1] if e.sent<ref['stop']]
    for i,call in enumerate(actual[1]):
        if call.sent>=row['stop']:
            break
        twin = ctrl[i] if ok and i<len(ctrl) and call.route==ctrl[i].route else None
        ok = twin is not None and twin.status==call.status
        first.setdefault(call.idx,(call,twin))

    for j,(start,q,_) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        if event is not None:
            masks,stamp,reader = seen[event.sent]
        for k,tail in enumerate(('','_loss')):
            cue = signals[j].get((k,1,0))
            added = extra[j].get(('effect'+tail,0))
            if added and (not cue or added[0]<cue[0]):
                cue = added
            for channel in ('joint','request','reader'):
                base = None
                for z,name in enumerate(NAMES):
                    if z>=3 and channel=='joint':
                        continue  # no side channel for operation loss
                    m = None if event is None else masks[k][z]
                    e = None if event is None else event._replace(
                        placed=reader if channel=='reader' else stamp, estimates=(m,))
                    signal = cue if channel=='joint' else None
                    v = shared.evaluate(e,twin,q,deadline,row['origin'],ref['origin'],0,signal)
                    if base is None:
                        base = dict(v)
                    v.update(gained=int(v['strict']>base['strict']),lost=int(v['strict']<base['strict']),
                        new_excl=int(v['excluded']>base['excluded']),
                        repaired=int(base['excluded']>v['excluded'] and not v['missing']),
                        unknown=int(not v['early'] and m==63),no_request=int(event is None))
                    out[f'{channel}/{name}{tail}/q{q}'].update({key:v[key] for key in FIELDS})
    for q in range(6):
        for tail in ('','_loss'):
            refstats = expected.get(f'effect{tail}/q{q}',Counter())
            stats = out.get(f'joint/current{tail}/q{q}',Counter())
            require(all(stats[x]==refstats[x] for x in FIELDS[:9]))
    return dict(out)


def score(records,source,table,short):
    totals = defaultdict(Counter)
    blocks = []
    for b,d,l,c,order,rows in records:
        require(''.join(rows)==order and set(order)==set('AT'))
        counts = compare(b,d,l,c,rows,source,table,short)
        compact = {}
        for key,v in counts.items():
            totals[key].update(v)
            if key.startswith(('joint/','request/','reader/')):
                compact[key] = [v[x] for x in FIELDS]
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,order=order,counts=compact))
    return dict(totals=totals,blocks=blocks,fields=FIELDS)
