"""Post-seal audit of the first loss of a 422 control, with no phase prediction.

The outer identity is only an audit join. It cannot reset a broken prefix.
There is no access to the estimator, its forecasts or the control truth labels.
"""
from bisect import bisect_left
from collections import Counter
from typing import NamedTuple


WHY = ('no_request', 'control_end', 'route_now', 'route_before', 'status_before')
OUTER = ('key_no_generation', 'key_no_rank', 'key_after_stop', 'key_prefix_diff',
         'key_route_diff', 'key_local_same')
FIELDS = ('n', 'common', *WHY, *OUTER, 'break_previous_generation', 'common_key_mismatch')


def _check(ok, reason):
    if not ok:
        raise ValueError('423 pairing: ' + reason)


class _Call(NamedTuple):
    key: tuple
    sent: int
    route: tuple
    status: int


def _stream(row):
    """Reconcile the launch observer, submitted calls and completed service ledger."""
    jobs = row['jobs']
    _check(len(jobs) == 2, 'expected two workers')
    outer = {}
    for item in row['outer']:
        _check(type(item) in (tuple, list) and len(item) == 4, 'outer record')
        slot, generation, rank, ticket = item
        _check(type(slot) is int and slot in (0, 1)
               and type(generation) is int and generation >= 1
               and type(rank) is int and rank >= 0, 'outer address')
        _check(type(ticket) is str and ticket and ticket not in outer, 'outer ticket')
        outer[ticket] = (slot, generation, rank)
    _check(outer.keys() == row['checked'].keys(), 'service ledger')
    line = []
    seen = set()
    for slot, roots in enumerate(jobs):
        # Slot denotes worker launch order in the fixed fixture. The local
        # lane number depends on scheduling and is never compared across runs.
        for generation, root in enumerate(roots, 1):
            seq = root['key'][1]
            _check(type(seq) is int and seq == generation, 'generation order')
            for rank, call in enumerate(root['calls']):
                ticket, route, sent, _, _, status, _ = call
                _check(type(ticket) is str and ticket not in seen and
                       outer.get(ticket) == (slot, generation, rank), 'wrong or reused binding')
                _check(row['checked'][ticket][0] == route, 'route disagrees with receiver')
                seen.add(ticket)
                if slot == 1:
                    _check(not line or sent >= line[-1].sent, 'out of order')
                    line.append(_Call(outer[ticket], sent, route, status))
    _check(seen == outer.keys(), 'extra binding')
    return line, seen


def _failure(line, control):
    """Find the first difference once, independently of transition membership."""
    for i, current in enumerate(line):
        if i >= len(control):
            return i, 'control_end'
        if current.route != control[i].route:
            return i, 'route'
        if current.status != control[i].status:
            return i, 'status'
    return len(line), None


def _outer_reason(call, measured, reference, generations, stop):
    """Partition rejected requests, never return a replacement reference."""
    slot, generation, rank = call.key
    if generation > generations:
        return 'key_no_generation'
    candidate = reference.get(call.key)
    if candidate is None:
        return 'key_no_rank'
    if candidate.sent >= stop:
        return 'key_after_stop'
    for i in range(rank):
        key = slot, generation, i
        a, b = measured[key], reference[key]
        if a.route != b.route or a.status != b.status:
            return 'key_prefix_diff'
    return 'key_local_same' if call.route == candidate.route else 'key_route_diff'


def audit(pair):
    """Return only counts by observed phase. The input pair is already verified by 422.

    n = common + sum(WHY). OUTER partitions the rejected rows with a request.
    The two generation indicators are subsets, not additional loss categories.
    """
    a, b = pair['1'], pair['0']
    active, observed = _stream(a)
    baseline, controls = _stream(b)
    _check(observed.isdisjoint(controls), 'ticket reused across executions')
    line = [r for r in active if r.sent < a['stop']]
    control = [r for r in baseline if r.sent < b['stop']]
    measured = {r.key: r for r in line}
    reference = {r.key: r for r in baseline}
    first, cause = _failure(line, control)
    times = [r.sent for r in line]
    starts = [s for s, _, _ in a['truth']]
    _check(starts == sorted(set(starts)), 'reference chronology')
    summary = {}
    for j, (start, phase, _) in enumerate(a['truth']):
        if not j or start >= a['stop']:
            continue
        _check(type(phase) is int and 0 <= phase <= 5, 'phase')
        row = summary.setdefault('match/q' + str(phase), Counter(dict.fromkeys(FIELDS, 0)))
        row['n'] += 1
        i = bisect_left(times, start)
        if i == len(times) or (j + 1 < len(starts) and times[i] >= starts[j + 1]):
            row['no_request'] += 1
            continue
        call = line[i]
        # A status mismatch affects subsequent requests only. At the current
        # request its status would be future information.
        if i < first or (i == first and cause == 'status'):
            row['common'] += 1
            row['common_key_mismatch'] += int(call.key != control[i].key)
            continue
        reason = cause
        if cause == 'route':
            reason = 'route_now' if i == first else 'route_before'
        elif cause == 'status':
            reason = 'status_before'
        row[reason] += 1
        row['break_previous_generation'] += int(line[first].key[1] < call.key[1])
        row[_outer_reason(call, measured, reference, len(b['jobs'][1]), b['stop'])] += 1
    for r in summary.values():
        lost = r['n'] - r['common']
        _check(lost == sum(r[k] for k in WHY), 'first-break partition')
        _check(lost - r['no_request'] == sum(r[k] for k in OUTER), 'outer partition')
        _check(r['break_previous_generation'] <= lost - r['no_request'] and
               r['common_key_mismatch'] <= r['common'], 'diagnostic subset')
    return summary
