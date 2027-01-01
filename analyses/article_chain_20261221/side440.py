"""Descriptive audit. No labels or current outcomes enter the live counter."""
from bisect import bisect_right
from collections import Counter
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0,str(HERE))
from capture438b import c,require


def ns(t):
    return int(1e9*t)


def elapsed(e):
    return int(1e6*e['latency_ms'])


def before(row):
    """Process all events, including the tail. Score only before the cut.

    A pending authentication can be consumed by an O or by a POST at the
    peer. The latter is then a pending peer record, followed by a flow.
    At most one of each direct call's possible side effects is its own.
    Only previous completed server *codes* are used here.
    """
    auth = peer = flow = 0
    prev = 0
    side = []
    schema = {'http':'bytes latency_ms method occurred_s path received_s source status target',
              'auth':'occurred_s received_s source success',
              'flow':'bytes occurred_s received_s source'}
    for i,e in enumerate(row['events']):
        tag = e['source']
        stamp = e['received_s']
        require(prev<stamp and e['occurred_s']<=stamp and ' '.join(sorted(e))==schema[tag])
        prev = stamp
        if auth+peer+flow==0:
            side = []
        if tag=='auth':
            auth += 1
            side.append(e)
        elif tag=='flow':
            peer -= 1
            flow += 1
            side.append(e)
        elif e['target']=='peer':
            auth -= int(e['method']=='POST')
            peer += 1
            side.append(e)
        else:
            op = c.operation(e)
            # O could have caused one authentication. J or R could have
            # reached one peer and consumed it with one flow. At issue do
            # not know whether this time the corresponding action succeeded.
            possible_self = (op=='O' and auth>0) or (op in 'JR' and flow>0)
            concurrent = auth+peer+flow>int(possible_self)
            if stamp<row['observation_end_s']:
                yield i,op,(auth,peer,flow),concurrent,tuple(side)
            # Only for subsequent observations. This correspondence is a
            # property of the archived fixture, checked against its traces.
            if op=='O':
                require(e['status'] in (200,401,409))
            if op in 'JR':
                require(e['status'] in (200,409))
            if op=='O' and e['status']!=409:
                auth -= 1
            if op in 'JR' and e['status']==200:
                flow -= 1
        require(min(auth,peer,flow)>=0 and auth+peer+flow<=2)
    require(auth+peer+flow==0)


def blocks(row,events,links,stats,side_starts):
    """Account for unresolved blocks after both replies. Never predict here."""
    seq = [(e['received_s'],i,None) for i,e in events.items()]
    for r in row['clients']:
        require(sorted(r)==['actor','latency_ms','status','time_s'])
        seq.append((r['time_s'],None,r))
    direct = set(events)
    side = [e for i,e in enumerate(row['events']) if i not in direct]
    times = [e['received_s'] for e in side]
    opened = []
    replies = []
    prior = dict.fromkeys(c.ref.ACTORS,0)
    last = 0
    for t,i,r in sorted(seq):
        if i is not None:
            opened.append(i)
            continue
        replies.append(r)
        if len(replies)<len(opened):
            continue
        require(len(opened)==len(replies))
        missing = [j for j in opened if links[j][0] not in c.ref.ACTORS
                   and events[j]['received_s']<row['observation_end_s']]
        if missing:
            require(len(opened)==len(missing)==2)
            x,y = [events[j] for j in opened]
            require(y['received_s']<replies[0]['time_s'])
            require(x['status']==y['status']==replies[0]['status']==replies[1]['status'])
            require({r['actor'] for r in replies}==set(c.ref.ACTORS))
            stats['pairs'] += 1
            require(side_starts.get(opened[0],float('inf'))>last)
            aux = side[bisect_right(times,last):bisect_right(times,y['received_s'])]
            stats['pairs_with_side'] += bool(aux)
            stats['side_before_previous_return'] += any(ns(e['received_s'])<=max(prior.values())
                                                         for e in aux)
            for e in aux:
                if e.get('target')=='peer':
                    stats['peer_records'] += 1
                    stats['peer_overlaps_previous_return'] += (
                        ns(e['occurred_s'])-elapsed(e)+1000 < max(prior.values()))
            # Compare the two orientations under separate restrictions. No
            # use of either future reply is allowed when forecasting a call.
            tests = Counter()
            for order in (replies,replies[::-1]):
                prior_ok = []
                fit = []
                naive = []
                for e,r in zip((x,y),order,strict=True):
                    start = ns(e['occurred_s'])-elapsed(e)
                    prior_ok.append(prior[r['actor']]<=start+1000)
                    fit.append(ns(e['received_s'])-start<=elapsed(r)+1000)
                    naive.append(ns(r['time_s'])-elapsed(r)<=start+1000)
                tests['previous_http_only'] += prior_ok[0]
                tests['lengths_only'] += all(fit)
                tests['timed413'] += all(prior_ok+fit)
                tests['naive_start'] += all(naive)
            for name,count in tests.items():
                stats[name+'_'+str(count)] += 1
        for r in replies:
            prior[r['actor']] = ns(r['time_s'])
        last = events[opened[-1]]['received_s']
        opened,replies = [],[]
    require(not opened and not replies)


def audit():
    windows,signals,ambiguous,details = (Counter() for _ in range(4))
    split = {k:Counter() for k in ('r04','r05','r06')}
    lags = []
    for name,_,row,rec in c.inputs(False):
        events = c.ref.direct(row)
        links = c.ref.compatibility(events,row['clients'])
        truth = row['truth']
        stamps = [item['time_s'] for item in truth]
        returns = [r['time_s'] for r in row['clients']]
        require(returns==sorted(returns))
        q4 = {i for i,e in enumerate(truth) if i and e['state']==4}
        windows['q4'] += len(q4)
        own = {z:[] for z in q4}
        split[name]['records'] += 1
        bound = 0
        starts = {}
        direct_seen = 0
        for i,op,balance,extra,side in before(row):
            e = events[i]
            t = e['received_s']
            z = bisect_right(stamps,t)-1
            who = links[i][0]
            unknown = who not in c.ref.ACTORS
            if unknown and side:
                starts[i] = side[0]['received_s']
            split[name]['calls'] += 1
            split[name]['extra'] += extra
            split[name]['ambiguous'] += unknown
            if unknown:
                details['op_'+op] += 1
                details['global_q'+str(truth[z]['state'])] += 1
            else:
                r = rec['rows'][bound]
                require(who==r[5] and t==r[7] and c.a.operation(r)==op)
                bound += 1
            signals['H_total'] += op=='H'
            if extra:
                signals['total'] += 1
                signals['op_'+op] += 1
                signals['ambiguous'] += unknown
                first = side[0]['received_s']
                signals['return_during'] += bisect_right(returns,t)!=bisect_right(returns,first)
                signals['other_direct_pending'] += direct_seen>bisect_right(returns,t)
                if op=='H':
                    require(balance==(0,1,0))
                    last_peer = next(x for x in reversed(side) if x.get('target')=='peer')
                    signals['H_ambiguous'] += unknown
                    lag = ns(t)-ns(last_peer['received_s'])
                    start = ns(e['occurred_s'])-elapsed(e)
                    signals['H_predates_start_proxy'] += ns(last_peer['received_s'])+1000 < start
                    lags.append(lag)
            if z in q4 and t<stamps[z]+.25:
                own[z].append((op,who,balance,extra))
            direct_seen += 1
        require(bound==len(rec['rows']))
        for seq in own.values():
            earlier = 0
            for op,who,balance,extra in seq:
                if who not in c.ref.ACTORS:
                    earlier += 1
                    windows['prior_ambiguous_'+op] += 1
                    windows['prior_ambiguous_extra'] += extra
                elif who=='agent':
                    windows['available'] += 1
                    windows['first_'+op] += 1
                    windows['first_extra'] += extra
                    windows['first_no_side'] += sum(balance)==0
                    windows['first_flow_only'] += balance==(0,0,1)
                    break
            windows['has_prior_ambiguous'] += earlier>0
        blocks(row,events,links,ambiguous,starts)
    require(sum(s['calls'] for s in split.values())==204786)
    require(sum(s['ambiguous'] for s in split.values())==2*ambiguous['pairs']==2320)
    require(windows['q4']==191 and windows['available']==187)
    require(sum(s['extra'] for s in split.values())==signals['total'])
    return dict(records=split,competition=signals,windows=windows,unresolved=details,
                closed_pairs=ambiguous,H_peer_lag_ns=[min(lags),max(lags)])


if __name__=='__main__':
    require(sys.argv[1:] in (['--verify'],['--calculate']))
    doc = audit()
    path = HERE/'side440.json'
    if sys.argv[1:] == ['--verify']:
        require(json.loads(path.read_bytes())==doc)
    else:
        with path.open('x',encoding='utf8',newline='\n') as f:
            json.dump(doc,f,sort_keys=True,indent=2)
            f.write('\n')
    print(doc)
