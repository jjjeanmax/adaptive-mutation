"""Verify the frozen prospective comparison without opening any live connections."""
import argparse
from collections import Counter, defaultdict
from contextlib import closing
from itertools import product
import json
import sqlite3
from types import SimpleNamespace
from uuid import UUID

import audit_reservation as prior
from contrast26 import layout, run
from reservation.sink import check
from reservation.monitor import MS, PHASES

OBS = run.BASE/'observed'
PIN = 'c58db111169f4307e5da6502db9ec1796b6524163b7886cc4457d30d27bbc9fa'
INDEX = 'e8617a5861a47cfb9646c139e267f2f6914055e5441f79722be22425ae7ccd1c'
LIMIT = 250 * MS
# Original reconciler, with the three entry points and cardinality scoped
# to this study only. No global modifications to the historical trial.
replay = run.isolated(prior.reconcile, N=layout.N, m=SimpleNamespace(
    MS=MS, view=run.view, estimate=run.estimate, action=run.action))


def load(pin, index):
    check(pin is not None and index is not None)
    loader = run.isolated(prior.load, N=layout.N, OBS=OBS, PIN=pin, INDEX=index,
                          schedule=layout.schedule, c=SimpleNamespace(
                              digest=run.original.digest, PLAN=run.PLAN, pins=run.pins))
    return loader()


def validate_service(op, kind, event):
    """Match the operation and secondary use to the allocation, including controls."""
    def digest(value):
        return run.original.digest(value.encode())
    start, opened, cut = event['start'], event['opened'], event['cut']
    check(all(type(n) is int for n in (start, opened, cut)) and 0 < opened < start <= cut)
    channel = event['request']['channel']
    if kind == 'channel':
        check(UUID(hex=channel).version == 4 and channel != op)
    else:
        check(channel is None)
    src = {'items': 'edge', 'access': 'edge', 'channel': 'other'}.get(kind, 'local')
    route = dict(id=op, src=src, dst='store', channel=channel)
    field = 'content' if kind in ('find', 'retain') else kind
    items = ['entry'] if kind == 'items' else ['sample'] if field == 'content' else None
    secondary = None
    if field == 'content':
        returned, used = event['secondary']
        a, b = returned['returned_ns'], used['used_ns']
        check(type(a) is type(b) is int and start <= a < b <= cut)
        body, key = digest(op+'/sample'), digest('entry')
        secondary = [
            dict(id=op, part=1, key_digest=key, body_digest=digest(body), returned_ns=a),
            dict(id=op, part=1, query_digest=key if kind == 'find' else None,
                 matches=[body] if kind == 'find' else None, used_ns=b,
                 stored_digest=digest(body) if kind == 'retain' else None,
                 object_id='copy' if kind == 'retain' else None)]
    check(event == dict(request=dict(route, fields=[field]), secondary=secondary,
                        reply=dict(route, items=items, access=True if kind == 'access' else None),
                        opened=opened, start=start, cut=cut))


def reconcile(data, db):
    rows = list(replay(data, db))
    check(len(rows) == layout.N)
    for i, (row, ref) in enumerate(zip(rows, data['truth'][1:], strict=True)):
        start = 14 * i
        calls = data['calls'][start:start + 14]
        service = calls[1]['reply']['answer']['service']
        validate_service(ref['identity']['operation'], ref['job']['kind'], service)
        check(service['cut'] <= calls[1]['reply']['stamp'])
        # All durations below use the original coordinator clock. Arrival
        # of the remote receipt is a conservative upper bound for reception.
        origin = calls[0]['sent']
        frame, decision = data['issued'][2*i:2*i+2]
        check(frame['answer']['selected'] == row['selected'])
        check(row['issued'] <= row['ack'] <= decision['at']-origin <= row['commit'])
        row.update(allowed=decision['entry']['action'], valid=frame['answer']['valid'],
                   check_ns=decision['at']-origin, compute_ns=frame['issued']-frame['tick'],
                   receipt_ns=row['ack']-row['issued'])
    return rows


def timing(values):
    values = sorted(values)
    n = len(values)
    check(n > 0)
    return dict(n=n, min=values[0], p50=values[(n-1)//2], p95=values[(95*n-1)//100],
                max=values[-1], under_250ms=sum(t < LIMIT for t in values))


def favorable(extra, routine):
    if extra == 0 or routine == 0:
        return 0
    return 1 if extra == routine == 1 else None


def comparison(left, right):
    check(left.keys() == right.keys())
    bins = Counter((left[k], right[k]) for k in left)
    return dict(only_first=bins[1, 0], only_second=bins[0, 1],
                both=bins[1, 1], neither=bins[0, 0],
                unknown=sum(n for pair, n in bins.items() if None in pair), n=len(left))


def score(rows):
    by_phase, by_case = defaultdict(Counter), defaultdict(Counter)
    totals, conditions = defaultdict(Counter), defaultdict(Counter)
    per_arm = defaultdict(dict)
    for row in rows:
        arm, case, i, extra = row['arm'], row['case'], row['block'], row['extra']
        check((i, case, extra) not in per_arm[arm])
        per_arm[arm][i, case, extra] = row
        y = row['y']
        goal = y if extra or y is None else 1-y
        sla = not row['errors'] and not row['late']
        row['strict'] = prior.v.joint(goal, int(sla))
        side = 'extra' if extra else 'routine'
        for counts in (totals[arm], conditions[arm+'/'+case]):
            counts.update(n=1, service_requests=4, errors=row['errors'], late=row['late'],
                          sla_met=int(sla), delivered=int(row['ack'] < LIMIT),
                          exceeded_forecast=int(row['peak'] > row['upper']),
                          invalid=int(not row['valid']), changed=int(row['applied'] != 'a0'),
                          vetoed=int(row['selected'] != row['allowed']),
                          expired_at_service=int(row['allowed'] != row['applied']))
            counts[side+'_strict'] += int(row['strict'] == 1)
            counts[side+'_complete'] += int(y == 1)
            counts[side+'_not_complete'] += int(y == 0)
            counts[side+'_unknown'] += int(y is None)
            counts[side+'_sla_met'] += int(sla)
            counts[side+'_ack_under_250ms'] += int(row['ack'] < LIMIT)
            for name in ('selected', 'allowed', 'applied'):
                counts[name+'_'+row[name]] += 1
        if arm == 'phase':
            truth, ps = row['truth'], row['phases']
            for counter in (by_phase[truth], by_case[case]):
                counter.update(n=1, correct=int(ps == [truth] and row['ack'] < LIMIT),
                               late=int(row['ack'] >= LIMIT), ambiguous=int(len(ps) > 1),
                               excluded=int(truth not in ps), singleton=int(len(ps) == 1),
                               false_routine=int(extra and ps == ['q0']),
                               false_incident=int(not extra and 'q0' not in ps))
        else:
            check(row['phases'] == list(PHASES) and row['mechanism'] is None)
    keys = list(product(range(len(layout.BLOCKS)), layout.CASES))
    check(set(per_arm) == set(layout.ARMS) and set(by_phase) == set(PHASES))
    for label, item in by_phase.items():
        check(item['n'] == (160 if label == 'q0' else 32))
        item['passes'] = 5*item['correct'] >= 4*item['n'] and 20*item['excluded'] <= item['n']
    pairs, times = {}, {}
    for arm, group in per_arm.items():
        check(set(group) == {(i, c, e) for i, c in keys for e in (False, True)})
        pairs[arm] = {(i, c): favorable(group[i,c,True]['strict'], group[i,c,False]['strict'])
                      for i, c in keys}
        totals[arm]['favorable'] = sum(v == 1 for v in pairs[arm].values())
        totals[arm]['uncertain'] = sum(v is None for v in pairs[arm].values())
        times[arm] = {field: timing(r[field] for r in group.values())
                      for field in ('compute_ns', 'issued', 'receipt_ns', 'ack', 'check_ns', 'commit',
                                    'elapsed', 'peak')}
    contrasts = {}
    for a, b in [('phase', 'observable'), ('phase', 'static'), ('observable', 'static')]:
        left, right = per_arm[a], per_arm[b]
        diffs = {'different_'+key: sum(left[k][key] != right[k][key] for k in left)
                 for key in ('selected', 'allowed', 'applied', 'y', 'strict')}
        contrasts[a+'/'+b] = dict(comparison(pairs[a], pairs[b]), **diffs)
    return dict(by_phase=by_phase, by_case=by_case, policies=totals, conditions=conditions,
                paired=contrasts, timing_ns=times, episodes=len(rows), blocks=len(keys))


def report(pin=PIN, index=INDEX):
    data = load(pin, index)
    uri = (OBS/'recipient.sqlite').as_uri()+'?mode=ro'
    with closing(sqlite3.connect(uri, uri=True)) as db:
        return dict(score(reconcile(data, db)), pin=pin, index=index,
                    calls=len(data['calls']), sqlite_rows=4*layout.N)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--pin', default=PIN)
    parser.add_argument('--index', default=INDEX)
    parser.add_argument('--write', action='store_true')
    args = parser.parse_args()
    result = report(args.pin, args.index)
    path = run.BASE/'result.json'
    if args.write:
        with path.open('x', encoding='utf-8', newline='\n') as f:
            json.dump(result, f, indent=2, sort_keys=True)
            f.write('\n')
    else:
        check(result == json.loads(path.read_bytes()))
    print('Verified', result['episodes'], 'episodes,', result['calls'], 'exchanges,',
          result['sqlite_rows'], 'recipient rows')
    print(result['paired'])
