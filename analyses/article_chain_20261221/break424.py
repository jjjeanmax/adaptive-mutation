"""First divergence of the calls in two sealed 423 executions, without phase data.

All time differences are signed nanoseconds, LEFT minus RIGHT. A positive value
means more elapsed time on the left. 'wait' covers recorded gate entry to resume
inside jobs (including instrumentation there), 'calls' covers send to return,
and 'residual' includes setup, uninstrumented gaps and inter-job waits. These
are elapsed intervals, not a causal estimate of cost.

Positions are zero-based, except for one-based generation. For comparability
with 422, requests enter if sent before stop. The status of the current
request only affects a later comparison. As in 423, a late return's status
can identify a retrospective break. Mark that case explicitly and omit the
return-time comparison because its endpoint is outside the observation window.
"""
from typing import NamedTuple


def _check(condition):
    if not condition:
        raise ValueError('inconsistent 424 timing record')


class _Call(NamedTuple):
    generation: int
    rank: int
    route: tuple
    sent: int
    back: int
    status: int
    censored: bool


class _Run(NamedTuple):
    stop: int
    calls: list
    waits: list
    changes: list


def _op(route):
    site, verb, path = route
    if verb == 'POST':
        return {'/session': 'O', '/handoff': 'H', '/relay': 'J'}.get(path, 'X')
    _check(verb == 'GET')
    if path in ('/', '/info'):
        return 'G' if site == 'registry' else 'D'
    if path == '/items' or path.startswith('/items/'):
        return 'C'
    return 'R' if path.startswith('/relay/') else 'X'


def _run(row):
    origin = row['origin']
    stop = row['stop'] - origin
    _check(type(stop) is int and stop > 0)
    waits, calls, changes = [], [], []
    for generation, job in enumerate(row['jobs'][1], 1):
        for gate in job['gate']:
            start, end = gate[0] - origin, gate[-1] - origin
            _check(0 <= start <= end)
            if start < stop:
                waits.append((start, min(stop, end)))
        for rank, record in enumerate(job['calls']):
            start, end = record[2] - origin, record[4] - origin
            _check(0 <= start <= end and (not calls or start >= calls[-1].back))
            if start < stop:
                _check(type(record[5]) is int)
                calls.append(_Call(generation, rank, record[1], start, min(end, stop),
                                   record[5], end >= stop))
    for event in row['changes']:
        start, end = event[0] - origin, event[1] - origin
        _check(0 <= start <= end)
        if start < stop:
            changes.append((start, min(stop, end)))
    # Intervals within this worker must have no positive overlap.
    cursor = 0
    for start, end in sorted(waits + [(c.sent, c.back) for c in calls]):
        _check(start >= cursor)
        cursor = end
    return _Run(stop, calls, waits, changes)


def _parts(run, at):
    waits = sum(min(end, at) - start for start, end in run.waits if start < at)
    calls = sum(min(c.back, at) - c.sent for c in run.calls if c.sent < at)
    _check(waits + calls <= at <= run.stop)
    return dict(elapsed=at, wait=waits, calls=calls, residual=at - waits - calls)


def _drift(left, right, t, u):
    a, b = _parts(left, t), _parts(right, u)
    return {field: a[field] - b[field] for field in a}


def _summary(call):
    if call is None:
        return None
    return dict(generation=call.generation, rank=call.rank, op=_op(call.route),
                status=call.status, censored=call.censored)


def _touch(changes, t, u):
    # Inclusive, even for an instantaneous switch or tied timestamps.
    return any(s <= max(t, u) and min(t, u) <= e for s, e in changes)


def _near(left, right, x, y):
    """Check each run's own relative switch interval against the two relative stamps.

    The two changes need not happen at the same offset. These flags describe
    coincidence, not whether a switch caused the difference.
    """
    send = back = None
    if x and y:
        send = _touch(left.changes, x.sent, y.sent) or _touch(right.changes, x.sent, y.sent)
        if not (x.censored or y.censored):
            back = _touch(left.changes, x.back, y.back) or _touch(right.changes, x.back, y.back)
    return dict(between_send=send, between_return=back,
                overlap_left=_touch(left.changes, x.sent, x.back) if x else None,
                overlap_right=_touch(right.changes, y.sent, y.back) if y else None)


def audit(left, right):
    """Return one JSON-safe diagnostic record, without tickets, paths or clock origins.

    common counts comparable current requests up to the loss of the prefix.
    For a horizon-only difference no matched divergence exists, so both
    decompositions are null. The previous call remains available for context.
    """
    a, b = _run(left), _run(right)
    m, n = len(a.calls), len(b.calls)
    i = 0
    while i < min(m, n):
        x, y = a.calls[i], b.calls[i]
        if x.route != y.route:
            kind = 'route'
            break
        if x.status != y.status:
            kind = 'status'
            break
        i += 1
    else:
        kind = 'left_end' if m < n else 'right_end' if m > n else 'equal'
    x = a.calls[i] if i < m else None
    y = b.calls[i] if i < n else None
    prev = a.calls[i-1] if i else None
    send_ns = return_ns = None
    if x and y:
        send_ns = _drift(a, b, x.sent, y.sent)
        if not (x.censored or y.censored):
            return_ns = _drift(a, b, x.back, y.back)
    return dict(kind=kind, index0=i if kind != 'equal' else None, left_n=m, right_n=n,
                common=i + int(kind == 'status'),
                left_late=sum(c.censored for c in a.calls), right_late=sum(c.censored for c in b.calls),
                previous=[_op(prev.route), prev.status] if prev else None,
                left=_summary(x), right=_summary(y),
                send_ns=send_ns, return_ns=return_ns, **_near(a, b, x, y))
