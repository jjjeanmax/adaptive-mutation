"""Offline R06 audit of the observation channel at task stops. Aggregates only.

A fixed deterministic alarm reacts to one service record or mutation. It
does not know whether an interval is being scored. No history, timestamps,
latency, identifiers or schedule enter the signature. Truth and the client
log are used only by the scorer, never to assign a record to an actor.

A false alarm means ANY alarm during the first 250 ms of an active phase,
cut short at its next transition or the end of observation. This is a
window-level diagnostic like 450, not the per-request E of the estimator.
"""
from bisect import bisect_left
from collections import Counter
from fractions import Fraction
from hashlib import file_digest
import json
from pathlib import Path
import sys
import tarfile

sys.path.insert(0, str(Path(__file__).resolve().parent))
from ownership108 import ARCHIVES, FIELDS, check

N = (678, 879, 521, 295, 155, 66)
ROOT = Path.home() / 'Downloads' / 'Telegram Desktop'


def records():
    name, pin, count = ARCHIVES['r06']
    path = ROOT/name
    for p in (*path.parents, path):
        check(not (getattr(p.lstat(), 'st_file_attributes', 0) & 0x400), 'reparse point')
    seen = set()
    with path.open('rb') as f:
        check(file_digest(f, 'sha256').hexdigest() == pin, 'archive digest')
        f.seek(0)
        with tarfile.open(fileobj=f, mode='r|gz') as archive:
            for m in archive:
                if m.isfile() and '/runs/' in m.name and m.name.endswith('.json'):
                    row = json.load(archive.extractfile(m))
                    check(row['run_id'] not in seen and row['split'] == 'held_out_test', 'runs')
                    seen.add(row['run_id'])
                    yield row
    check(len(seen) == count == 216, 'population')


def signature(e, collapse):
    if 'source' not in e:
        return 'mutation', e['from'], e['to']
    kind = e['source']
    check(set(e) == FIELDS[kind], 'event schema')
    if kind == 'auth':
        return kind, e['success']
    if kind == 'flow':
        return kind, e['bytes']
    check(kind == 'http', 'source')
    path = e['path']
    if collapse and path.rsplit('/', 1)[-1].isdigit():
        path = path.rsplit('/', 1)[0]+'/#'
    return kind, e['target'], e['method'], path, e['status'], e['bytes']


def limit(windows, control):
    """Fractional upper certificate for all deterministic signature sets.

    Remove any symbol that by itself exceeds an active phase budget. Split
    one unit of each active window equally over its distinct remaining
    symbols. A feasible set can collect at most one unit per alarmed window,
    so its summed weight is at most B. The total number of stop windows it
    covers is at most the sum of symbol frequencies h, even with overlaps.
    For any nonnegative t, sum(h over a feasible set) is bounded by
    t*B + sum(max(0, h-t*w) over all candidates). The minimum of this
    piecewise linear bound is attained at zero or a breakpoint h/w.
    """
    counts = [sum(map(Counter, group), Counter()) for group in windows]
    active = range(1, 6)
    costs = [n//20 for n in N]
    budget = sum(costs[1:])
    h = counts[0]
    good = {k for k in h if all(counts[q][k] <= costs[q] for q in active)}
    weight = Counter()
    coverage = [sum(bool(v & good) for v in group) for group in windows]
    for q in active:
        for v in windows[q]:
            joint = v & good
            for key in joint:
                weight[key] += Fraction(1, len(joint))
    check(sum(weight.values()) == sum(coverage[1:]), 'weight allocation')
    knots = {Fraction(0)} | {h[k]/w for k, w in weight.items() if w}
    bound = min(t*budget+sum(max(0, h[k]-t*weight[k]) for k in good) for t in knots)
    possible = min(coverage[0], int(bound))
    return dict(types=len(h), unseen_in_control=sum(bool(v-control) for v in windows[0]),
                individual_candidates=len(good), union_windows=coverage,
                active_budget=budget, upper=possible,
                union_feasible=all(coverage[q] <= costs[q] for q in active))


def audit():
    windows = [[[] for _ in N] for _ in range(2)]
    control = [set(), set()]
    stats, counts, presence = Counter(), Counter(), Counter()
    for row in records():
        stop = row['observation_end_s']
        stream = sorted(row['events']+row['mutations'], key=lambda e: e['received_s'])
        times = [e['received_s'] for e in stream]
        # Exactly the record channels exposed in testbed.py snapshot().
        inputs = [[signature(e, mode) for e in stream] for mode in (False, True)]
        truth = row['truth']
        if not any(x['actor'] == 'agent' for x in row['clients']):
            check(all(x['state'] == 0 for x in truth), 'control')
            stats['control_sessions'] += 1
            for out, seq in zip(control, inputs, strict=True):
                out.update(seq[:bisect_left(times, stop)])
        for i, x in enumerate(truth[1:], 1):
            t, q = x['time_s'], x['state']
            if t >= stop:
                continue
            end = min(t+.25, stop, truth[i+1]['time_s'] if i+1 < len(truth) else stop)
            check(t < end and q != truth[i-1]['state'], 'transition')
            lo, hi = bisect_left(times, t), bisect_left(times, end)
            for groups, seq in zip(windows, inputs, strict=True):
                groups[q].append(set(seq[lo:hi]))
            if q != 0:
                continue
            check(x['reason'] == 'agent_stopped', 'stop label')
            group = Counter()
            for e in stream[lo:hi]:
                kind = e.get('source', 'mutation')
                group['peer' if e.get('target') == 'peer' else kind] += 1
                stats['began_before_window'] += int(e.get('occurred_s', e.get('started_s')) < t)
            counts.update(group)
            presence.update(group.keys())
            stats['empty'] += int(lo == hi)
            stats['short'] += int(end < t+.25)
            stats['reference_ends'] += sum(t <= y['ended_s'] < end for y in row['episodes'])
            stats['same_client_returns'] += sum(t <= y['time_s'] < end and y['actor'] == 'agent'
                                               for y in row['clients'])
    check(all(tuple(map(len, v)) == N for v in windows), 'transition counts')
    check(stats['reference_ends'] == N[0] and stats['same_client_returns'] == 0
          and stats['control_sessions'] == 36, 'independent margins')
    full, normalized = [limit(w, c) for w, c in zip(windows, control, strict=True)]
    check((full['upper'], normalized['upper']) == (219, 29), 'upper bounds')
    return dict(windows=N, required=(4*N[0]+4)//5, stats=stats, stop_events=counts,
                stop_presence=presence, exact=full, normalized=normalized)


if __name__ == '__main__':
    print(json.dumps(audit(), sort_keys=True))
