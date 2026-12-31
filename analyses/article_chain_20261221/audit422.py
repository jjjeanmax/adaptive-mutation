"""Reconstruct idle intervals from two independent completion records.

Use the caller's return and the service's last outstanding completion on the
same lane. This audit reads neither phase labels nor the online observer.
"""
from collections import Counter


def _check(ok, reason):
    if not ok:
        raise ValueError("422: " + reason)


def _key(lane, generation):
    _check(type(lane) is int and lane > 0 and type(generation) is int
           and generation > 0, "invalid generation key")
    return lane, generation


def _ordered(*stamps):
    _check(all(type(t) is int for t in stamps)
           and all(a <= b for a, b in zip(stamps, stamps[1:])), "clock order")


def audit(row):
    """Check all direct and periodic reads, also those after the study horizon."""
    counts = Counter(jobs=0, empty=0, calls=0, early_after_seal=0,
                     samples=0, stale=0, direct=0, poll=0, covered=0,
                     covered_direct=0, covered_poll=0, without_done=0,
                     uncovered=0, mismatches=0)
    checked, done = row['checked'], row['done']
    tickets = set()
    intervals = {}
    lanes = set()
    for jobs in row['jobs']:
        previous_seal = last_done = None
        submissions = 0
        for i, job in enumerate(jobs):
            lane, generation = key = _key(*job['key'])
            _check(generation == i + 1 and key not in intervals, "reused or skipped generation")
            opened, begun, closed, seal = (job[k] for k in ('opened', 'begun', 'closed', 'seal'))
            _ordered(opened, begun, closed, seal)
            _check(closed < seal, "unconfirmed return")
            if i == 0:
                _check(lane not in lanes, "shared lane between workers")
                lanes.add(lane)
            else:
                _check(lane == jobs[i-1]['key'][0], "worker changed lane")
                _ordered(previous_seal, begun)
            previous_seal = seal
            returned = begun
            for ticket, route, start, placed, back, _, _ in job['calls']:
                _check(type(ticket) is str and ticket and ticket not in tickets
                       and ticket in done and ticket in checked, "missing or repeated ticket")
                tickets.add(ticket)
                seen, arrival, _, process = checked[ticket]
                _check(seen == route, "mismatched route")
                _ordered(returned, start, placed, arrival, process, back, closed)
                # The service callback can finish after the caller received the reply.
                _ordered(process, done[ticket])
                _check(process < done[ticket], "unconfirmed service completion")
                returned = back
                submissions += 1
                last_done = done[ticket] if last_done is None else max(last_done, done[ticket])
            counts['jobs'] += 1
            counts['empty'] += int(not job['calls'])
            counts['calls'] += len(job['calls'])
            counts['early_after_seal'] += int(last_done is not None and seal < last_done)
            end = jobs[i+1]['begun'] if i+1 < len(jobs) else None
            ready = max(seal, last_done) if submissions else seal
            intervals[key] = begun, seal, ready, end, submissions
    _check(tickets == checked.keys() == done.keys(), "unmatched service event")
    # Allocation precedes acquisition of the begin lock, so the first
    # recorded begin can legitimately be the second lane allocated.
    _check(lanes == set(range(1, len(lanes)+1)), "noncontiguous lanes")

    delivered = set()
    for kind, lane, generation, at, flags in row['samples']:
        key = _key(lane, generation)
        _check(kind in ('direct', 'poll') and key in intervals, "unknown probe")
        begun, seal, ready, end, submissions = intervals[key]
        _ordered(begun, at)
        stale = end is not None and at >= end
        if kind == 'direct':
            _check(key not in delivered and at >= seal, "duplicate or premature direct probe")
            delivered.add(key)
        else:
            _check(not stale, "poll addressed an obsolete generation")
        expected = (not stale and at >= ready,
                    not stale and at >= seal and submissions == 0, False)
        _check(type(flags) is tuple and all(type(v) is bool for v in flags)
               and flags == expected, "idle result mismatch")
        counts['samples'] += 1
        counts[kind] += 1
        counts['stale'] += int(stale)
        counts['covered'] += int(flags[0])
        counts['covered_' + kind] += int(flags[0])
        counts['without_done'] += int(flags[1])
        counts['uncovered'] += int(flags[2])
    _check(delivered == intervals.keys(), "missing direct probe")
    return counts
