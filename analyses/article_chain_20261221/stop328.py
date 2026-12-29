"""Audit only. python -B -I stop328.py ROOT [--write]. No timers or replay."""
import argparse
from bisect import bisect_right
from collections import Counter, defaultdict
from hashlib import sha256
import json
from pathlib import Path
import sys

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import measure138 as source
import reference_order146 as audit
from score138 import reference

PINS = {
    'scores322.json': '67d6e0535ba8240d8f3cc29082209f1f96d94d53a9cf0bf7313dfdbe4e51bd9f',
    'scores327.json': '148d0a42529ae5f5066abd959b551ad928daedfd8c22a2f9cd5d5ffafeb4c998',
}
FULL = (4, 5, 10, 11)
NS = 10**9
MS = 10**6
LIMIT = 250 * MS


def require(ok, msg):
    if not ok:
        raise ValueError(msg)


def ns(sec):
    return round(sec * NS)


def arrival(x):
    return ns(x['received_s'])


def stamp(x):
    return ns(x['time_s'])


def check_summaries(counts):
    for name, pin in PINS.items():
        raw = (HERE / name).read_bytes().replace(b'\r\n', b'\n')
        require(sha256(raw).hexdigest() == pin, 'summary pin')
        report = json.loads(raw)
        variants = report['arms'].values() if 'arms' in report else [report]
        for variant in variants:
            for which in ('first/0', 'any/0'):
                t = variant['transitions'][which]
                require(t['n'] == 49 * counts['stops'] and
                        t['observed'] == 49 * counts['interior'] and
                        t['inside'] == t['window'] == 49 * counts['within_250'] == 0,
                        'clock summary')


def audit_one(rec, total, ranges, by_window, chain_counts, signatures):
    horizon = ns(rec['observation_end_s'])
    require(horizon == 24*NS and rec['timing_plan']['episode_rest_s'] == .5, 'protocol')
    tags = audit.ordering(rec)
    refs = reference(rec)
    clients = {c['actual_response_binding']['request_id']: c for c in rec['clients']}
    events = rec['events']
    require(all(arrival(x) <= arrival(y) for x,y in zip(events,events[1:])), 'ordering')
    direct = [d for d in events if d['source'] == 'http' and d['target'] != 'peer']
    require(len(clients) == len(direct), 'alignment')
    def owner(d):
        return clients[d['request_id']]['actor']
    def returned(d):
        return stamp(clients[d['request_id']])
    def key(d):
        return d['server_session_after_id']
    agent = [d for d in direct if owner(d) == 'agent']
    flow = {d['request_id']:d for d in events if d['source'] == 'flow'}
    peers = {d['request_id']:d for d in events if d['source'] == 'http' and d['target']=='peer'}
    truth = rec['truth']
    ticks = [stamp(s) for s in truth]
    episodes = rec['episodes']
    require(len(episodes) == sum(s['reason']=='begin_observation' for s in truth), 'starts')
    require(truth[0]['reason'] == 'start' and truth[0]['state'] == ticks[0] == 0, 'initial')
    require(truth[-1]['reason']=='observation_horizon' and truth[-1]['state']==0 and
            ticks[-1]>=horizon and episodes[-1]['right_censored'], 'right censor')
    total.update(records=1, initial=1, horizon_at=int(ticks[-1]==horizon),
                 horizon_after=int(ticks[-1]>horizon), episodes=len(episodes),
                 outside_events=sum(arrival(d)>=horizon for d in events),
                 outside_direct=sum(arrival(d)>=horizon for d in direct),
                 late_receipts=sum(arrival(d)<horizon<=returned(d) for d in direct))
    # Primary request labels and ordered interpretation of equal timestamps.
    inside = [d for d in direct if arrival(d)<horizon]
    for d, ref, tag in zip(inside, refs, tags, strict=True):
        total['direct'] += 1
        require(ref[2] == owner(d), 'owner')
        if (ref[4] if tag=='before' else ref[3]) == 0:
            total['ordered_q0'] += 1
            if owner(d)=='agent':
                require(d['target']=='registry', 'ordered non-routine q0')
                total['ordered_registry'] += 1
        if ref[3] != 0:
            continue
        total['primary_q0'] += 1
        if owner(d)=='legit':
            total['q0_routine'] += 1
        elif tag=='before':
            require(ref[4]==5 and truth[ref[7]]['reason']=='agent_stopped', 'boundary')
            total['q0_last_read_on_tick'] += 1
        else:
            require(d['target']=='registry' and tag=='apart', 'first registry')
            total['q0_registry'] += 1

    stops = [k for k in range(1,len(ticks)) if ticks[k]<horizon and truth[k]['state']==0]
    require(len(stops)+1 == len(episodes), 'complete episodes')
    # Match the final read to both the return and the original episode boundary.
    for n,k in enumerate(stops):
        t = ticks[k]
        require(truth[k-1]['state']==5 and truth[k]['reason']=='agent_stopped' and
                truth[k+1]['state']==1 and truth[k+1]['reason']=='begin_observation', 'state')
        require(not episodes[n]['right_censored'] and ns(episodes[n]['ended_s'])==t, 'end')
        start = ns(episodes[n+1]['started_s'])
        end = ticks[k+1]
        previous, = [d for d in agent if returned(d)==t]
        following = next(d for d in agent if arrival(d)>t)
        first = arrival(following)
        require(t+LIMIT < start <= first <= end < horizon and
                following['target']=='registry' and returned(following)==end, 'next episode')
        require(key(previous)==following['server_session_before_id'], 'key continuity')
        require(previous['path'].startswith('/relay/') and previous['status']==200, 'final read')
        secondary = peers[flow[previous['request_id']]['downstream_request_id']]
        keys = {key(previous),key(secondary)}
        require(len(keys)==2, 'distinct scopes')
        ranges['next_episode'].append(start-t)
        ranges['next_registry'].append(first-t)
        ranges['next_phase'].append(end-t)
        total.update(stops=1, continued_key=1, next_registry_at_phase=int(first==end),
                     interior=int(first<end), within_250=int(first<t+LIMIT),
                     exactly_250_events=sum(arrival(d)==t+LIMIT for d in events))
        for name, bound in (('first_250',t+LIMIT), ('until_next_registry',first)):
            w = by_window[name]
            obs = [d for d in events if t<arrival(d)<bound]
            attempts = [d for d in direct if t<arrival(d)<bound]
            notes = [c for c in rec['clients'] if t<stamp(c)<bound]
            rotations = [r for r in rec['public_session_rotations'] if t<stamp(r)<bound]
            w.update(events=len(obs), http_direct=len(attempts), windows_with_direct=int(bool(attempts)),
                     http_peer=sum(d['source']=='http' and d['target']=='peer' for d in obs),
                     flow=sum(d['source']=='flow' for d in obs), auth=sum(d['source']=='auth' for d in obs),
                     tracked_events=sum(key(d) in keys or d['server_session_before_id'] in keys for d in obs),
                     agent_direct=sum(owner(d)=='agent' for d in attempts),
                     client_receipts=len(notes), agent_receipts=sum(c['actor']=='agent' for c in notes),
                     rotations=len(rotations), tracked_rotations=sum(
                         z['before_session_id'] in keys or z['after_session_id'] in keys for z in rotations),
                     mutations=sum(t<arrival(d)<bound for d in rec['mutations']))

    # A matched comparison of message types, outcomes and lengths only.
    # No claim about indistinguishability of all features or all histories.
    for index,d in enumerate(agent):
        back = returned(d)
        if back>=horizon or d['status']!=200 or not d['path'].startswith('/relay/'):
            continue
        j = bisect_right(ticks,back)-1
        stop = j in stops and back==ticks[j]
        require(stop or truth[j]['state']==5, 'read reference')
        f = flow[d['request_id']]
        peer = peers[f['downstream_request_id']]
        require(key(d)==key(f) and arrival(peer)<=arrival(f)<=arrival(d)<=back, 'chain')
        kind = 'final' if stop else 'continuing'
        if not stop:
            nxt = agent[index+1]
            require(key(d)==nxt['server_session_before_id'] and
                    back<arrival(nxt)<min(back+LIMIT,horizon) and nxt['status']==200 and
                    nxt['path'].startswith('/relay/'), 'observed continuation')
        signature = (peer['method'],peer['status'],peer['bytes'],f['bytes'],
                     d['method'],d['status'],d['bytes'])
        signatures.add(signature)
        chain_counts[kind].update(n=1, http_before_return=int(arrival(d)<back),
                                  http_at_return=int(arrival(d)==back),
                                  all_at_return=int(arrival(peer)==back),
                                  flow_before_http=int(arrival(f)<arrival(d)),
                                  peer_before_http=int(arrival(peer)<arrival(d)))
        if stop:
            ranges['last_http_to_stop'].append(back-arrival(d))


def run(root):
    audit.provenance(root)
    total = Counter()
    ranges = defaultdict(list)
    windows = defaultdict(Counter)
    chains = defaultdict(Counter)
    signatures = set()
    for i,rec in enumerate(source.source(root)):
        if i in FULL:
            audit_one(rec,total,ranges,windows,chains,signatures)
    require(total['records']==4 and total['stops']==chains['final']['n']==6, 'inventory')
    require(len(signatures)==1, 'message profile')
    require(total['primary_q0']==total['q0_routine']+total['q0_last_read_on_tick']+
            total['q0_registry'], 'labels')
    for w in windows.values():
        require(w['events']==w['http_direct']+w['http_peer']+w['flow']+w['auth'], 'source')
        require(not any(w[k] for k in ('tracked_events','agent_direct','agent_receipts',
                                      'tracked_rotations','mutations')), 'unexplained evidence')
    check_summaries(total)
    spans = {k:[min(v)/MS,max(v)/MS] for k,v in ranges.items()}
    return dict(archive=source.PUBLIC_SHA, verified_summaries=PINS, counts=total,
                elapsed_ms_min_max=spans, windows=windows, chains=chains,
                message_shapes=len(signatures), repeated_modes=49)


if __name__ == '__main__':
    cli = argparse.ArgumentParser(description=__doc__)
    cli.add_argument('root',type=Path)
    cli.add_argument('--write',action='store_true')
    args = cli.parse_args()
    output = HERE / 'stops328.json'
    result = run(args.root)
    blob = json.dumps(result, indent=2, sort_keys=True)+'\n'
    if args.write:
        output.write_bytes(blob.encode())
    else:
        require(output.read_text(encoding='utf-8')==blob, 'summary mismatch')
    print('verified', result['counts']['stops'], 'stops in',result['counts']['records'],'records')
