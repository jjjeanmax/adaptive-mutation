"""Evaluate live delivery and independent retirement. Neither supplies task intent."""
from collections import Counter, defaultdict
from bisect import bisect_right
from math import ceil

import audit422
import score421 as prev
from score405 import require, check, shared, inside, BOUND, DELAYS


def published(row,active,stats,delays):
    require(row['readings'].keys() == row['envelopes'].keys() == row['done'].keys())
    content = {}
    for side,jobs in enumerate(row['jobs']):
        for job in jobs:
            for ticket,_,sent,placed,back,_,_ in job['calls']:
                record,push,at = row['readings'][ticket]
                require(sent<=push<=placed and push<=at and record==row['envelopes'][ticket])
                _,arrival,(_,ready),process = row['checked'][ticket]
                require(process<=row['done'][ticket])
                if not active or sent>=row['stop']:
                    continue
                tag = ('ordinary','episode')[side]
                stats['received/'+tag].update(n=1,first=int(at<ready),pre_arrival=int(at<arrival),
                    before_handler=int(at<process),after_reply=int(at>=back))
                delays['delivery/'+tag].append(at-push)
                if side:
                    require(sent not in content)
                    content[sent] = at
    return content


def observe(row,first,c0,stats,delays):
    """Match by generation lifetime to the stop in that job. Includes no-request cases."""
    apps = row['jobs'][1]
    peers = row['jobs'][0]
    require(len(peers)==1)
    peer = peers[0]
    peer_intervals = [(row['checked'][c[0]][3],row['done'][c[0]]) for c in peer['calls']]
    samples = defaultdict(dict)
    for mode,lane,version,at,(empty,lost,incomplete) in row['samples']:
        if empty:
            samples[lane,version].setdefault(mode,at)
        require(not incomplete)
    end = row['stop']
    starts = [job['begun'] for job in apps]
    matched = set()
    for j,(start,q,why) in enumerate(row['truth']):
        if q or not j or start>=end:
            continue
        i = bisect_right(starts,start)-1
        require(i>=0 and i not in matched)
        matched.add(i)
        job = apps[i]
        require(job['begun']<=start<=job['closed']<=job['seal'])
        close = max([job['seal']]+[row['done'][c[0]] for c in job['calls']])
        fresh = starts[i+1] if i+1<len(starts) else end
        event,twin = first.get(j,(None,None))
        limit = min(start+BOUND,inside(row,j))
        stats['stops'].update(n=1,paired=int(twin is not None),no_request=int(event is None),
                              censored=int(limit<start+BOUND),
                              peer_future=int(any(start<t<end for t,_ in peer_intervals)))
        for kind in ('direct','poll','union'):
            marks = samples[job['key']]
            at = min(marks.values(),default=None) if kind=='union' else marks.get(kind)
            if at is not None:
                require(at>=close)
            if at is not None and at<end:
                delays['stop/'+kind].append(at-start)
            for lag in DELAYS:
                t = at + lag*1_000_000 if at is not None else None
                acquired = t is not None and t<min(fresh,end,inside(row,j))
                local = acquired and start<=t<limit and (event is None or t<event.sent)
                # The latency condition includes the unshifted paired application.
                absolute = local and twin is not None and t-row['origin']<twin.process-c0
                relative = local and twin is not None and t-event.sent<twin.process-twin.sent
                after = local and any(t<s<end for s,_ in peer_intervals)
                overlap = local and any(s<=t<e for s,e in peer_intervals)
                stats[f'idle/{kind}/{lag}'].update(n=1,acquired=int(acquired),own=int(local),
                    absolute=int(absolute),relative=int(relative),strict=int(absolute and relative),
                    before_start=int(acquired and t<start),later_peer=int(after),overlap=int(overlap),
                    initial_unknown=int(at is None),reused=int(t is not None and fresh<=t<end))
    for i,job in enumerate(apps):
        if i not in matched:
            require(all(t>=end for t in samples[job['key']].values()))
    require(all(t>=end for t in samples[peer['key']].values()))


def compare(b,d,l,c,pair,source,table,delays):
    row,ref = pair['1'],pair['0']
    # Unchanged 421 path on the same pair including all original checks.
    old = prev.compare(b,d,l,c,pair,source,table)
    out = defaultdict(Counter)
    for key in ('routine/cautious','routine/cautious_loss','delivery','audit'):
        out[key].update(old[key])
    for m in ('1','0'):
        out['audit422/'+m].update(audit422.audit(pair[m]))
    actual = check(row,(source,table))
    control = check(ref,None)
    variant = prev.requests(row,True,defaultdict(Counter))
    signals = prev.pauses(row,d,defaultdict(Counter))
    arrived = published(row,True,out,delays)
    published(ref,False,out,delays)
    first, ok = {},True
    ctrl = [e for e in control[1] if e.sent<ref['stop']]
    for i,call in enumerate(actual[1]):
        if call.sent>=row['stop']:
            break
        twin = ctrl[i] if ok and i<len(ctrl) and call.route==ctrl[i].route else None
        ok = twin is not None and twin.status==call.status
        first.setdefault(call.idx,(call,twin))

    observe(row,first,ref['origin'],out,delays)
    for j,(start,q,_) in enumerate(row['truth']):
        if j==0 or start>=row['stop']:
            continue
        deadline = min(start+BOUND,inside(row,j))
        event,twin = first.get(j,(None,None))
        for k,postfix in enumerate(('','_loss')):
            cue = signals[j].get((k,1,0))
            before = None
            for name in ('server','receiver'):
                e = event
                if e is not None:
                    stamp = e.ready if name=='server' else min(e.ready,arrived[e.sent])
                    e = e._replace(placed=stamp,estimates=variant[e.sent][1][k])
                v = shared.evaluate(e,twin,q,deadline,row['origin'],ref['origin'],1,cue)
                out[f'{name}{postfix}/q{q}'].update(v)
                if before is None:
                    before = v
                    continue
                for field in ('n','excluded','exact','early','missing','common'):
                    require(v[field]==before[field])
                assertive = dict(n=1,gained=int(v['strict']>before['strict']),
                                 lost=int(v['strict']<before['strict']),
                                 newly_timely_excluded=int(v['timely_excluded']>before['timely_excluded']),
                                 local_gain=int(v['own']>before['own']))
                out[f'delta{postfix}/q{q}'].update(assertive)
                if e and not v['early']:
                    out[f'first_call{postfix}/q{q}'].update(n=1,
                        first=int(e.placed<e.ready),paired=int(twin is not None),
                        before_arrival=int(e.placed<e.arrival))
    for postfix in ('','_loss'):
        for q in range(6):
            key = f'server{postfix}/q{q}'
            require(out.get(key)==old.get(f'both{postfix}/q{q}'))
    return dict(out)


def score(records,source,table):
    totals = defaultdict(lambda:defaultdict(Counter))
    blocks = []
    delays = defaultdict(list)
    for b,d,l,c,pair in records:
        counts = compare(b,d,l,c,pair,source,table,delays)
        for key,row in counts.items():
            for group in ('all',('static','mutated')[c],('fast','slow')[b]):
                totals[group][key].update(row)
        blocks.append(dict(pace=b,dwell=d,level=l,change=c,counts=counts))
    def distribution(values):
        s = sorted(values)
        return dict(n=len(s),low=s[0],median2=s[(len(s)-1)//2]+s[len(s)//2],
                    p95=s[ceil(len(s)*.95)-1],high=s[-1])
    return dict(blocks=blocks,totals=totals,ns={key:distribution(v) for key,v in delays.items()})
