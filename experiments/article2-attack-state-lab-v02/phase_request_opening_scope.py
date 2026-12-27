"""Passive, additive uncertainty about a previous opening on a specific service.

The adapter must verify the observation period, units, clock and binding of
all records. Service numbers are opaque local identities. No role, current
result, intervention or phase reference is an input. An opening is evidence
of activity only. A legitimate task can leave precisely the same history.
"""
from typing import NamedTuple

from phase_request_handler_history import OPEN, UNKNOWN, COUNT
from phase_request_order_bands import OrderHistory
from phase_request_two_lines import GAP, DEPTH, METHOD, status_ok, append, ALL

Q1, Q2, Q3 = 2, 4, 8
AGE_Q2 = 1_704_883_532  # Prior r05 training statistic from study 146.
CLEAR, FAILED, GRANTED, OTHER = range(4)


class Change(NamedTuple):
    service: int
    ended: int
    received: int


class Trail(NamedTuple):
    last: int = -1
    service: int = -1
    failures: int = 0
    opened: int = -1
    distance: int = 0
    start: int = -1  # Start of current POST run.


class Additions(NamedTuple):
    access: int = 0
    changed: int = 0
    boundary: int = 0


def _index(x):
    return type(x) is int and x >= 0


def _valid(change):
    return (type(change) is Change and all(map(_index, change))
            and change.ended <= change.received)


def outcome(method, kind, status, *, witness=None, rotated=None):
    """Classify a CLOSED record. None means no matched secondary record.

    When using the secondary channel the caller supplies the adapter's bit
    or no bit and a boolean rotation flag for every closed observation.
    An unsupported or conflicting POST can be a new opening, so reset.
    """
    if (type(kind) is not int or not 0 <= kind < COUNT
            or (status is not None and not status_ok(status))):
        return CLEAR
    if method == 'GET':
        return OTHER if witness is None and kind != OPEN else CLEAR
    if method != 'POST':
        return CLEAR
    if rotated is not None or witness is not None:
        if type(rotated) is not bool:
            return CLEAR
        if witness is None:
            return OTHER if kind not in (OPEN, UNKNOWN) and not rotated else CLEAR
        if (type(witness) is not bool or kind not in (OPEN, UNKNOWN)
                or witness != rotated or
                (status is not None and status != (200 if witness else 401))):
            return CLEAR
        return GRANTED if witness else FAILED
    if kind == UNKNOWN:
        return CLEAR
    if kind != OPEN:
        return OTHER
    return GRANTED if status == 200 else FAILED if status == 401 else CLEAR


def advance(past, at, method, service, event):
    """Only for a single closed operation on one line at this tick."""
    if (type(past) is not Trail or not _index(at) or at <= past.last
            or not _index(service) or type(method) is not str or method not in METHOD
            or type(event) is not int or event not in (CLEAR, FAILED, GRANTED, OTHER)
            or (method == 'GET' and event in (FAILED, GRANTED))):
        raise ValueError('invalid closed observation')
    if at - past.last > GAP:
        past = Trail()
    start = -1 if method == 'GET' else (past.start if past.start >= 0 else at)
    count = past.failures if past.service == service else 0
    if event == FAILED:
        return Trail(at, service, min(3, count + 1), -1, 0, start)
    if event == GRANTED and count == 3:
        return Trail(at, service, 0, at, 0, start)
    # Keep the four items making up the proof inside the history budget.
    if event == OTHER and past.opened >= 0 and past.distance + 4 < DEPTH:
        return past._replace(last=at, distance=past.distance+1, start=start)
    return Trail(last=at, start=start)


def extensions(past, at, method, service, notice=None):
    """Facts available strictly before intake. An unreceived notice has no effect."""
    if (type(past) is not Trail or not _index(at) or not _index(service)
            or past.last < 0 or not 0 < at-past.last <= GAP):
        return Additions()
    if method == 'POST':
        risk = (past.service == service and past.failures == 3
                and past.start >= 0 and at-past.start >= AGE_Q2)
        return Additions(boundary=Q3 if risk else 0)
    if method != 'GET' or past.opened < 0:
        return Additions()
    fresh = past.distance == 0 and past.service == service
    changed = (_valid(notice) and notice.service == past.service
               and past.opened < notice.ended <= notice.received < at)
    return Additions(Q3 if fresh else 0, Q1 if changed else 0)


def widen(base, additions, *, opening=True, change=True, boundary=False):
    if (type(base) is not int or not 1 <= base <= ALL
            or type(additions) is not Additions
            or any(type(a) is not int or a not in (0, limit)
                   for a,limit in zip(additions, (Q3, Q1, Q3), strict=True))
            or not all(type(v) is bool for v in (opening, change, boundary))):
        return ALL
    result = base
    if opening:
        result |= additions.access
    if change:
        result |= additions.changed
    if boundary and base == Q2:
        result |= additions.boundary
    return result


class _Lane(NamedTuple):
    history: tuple = ()
    last: int = -1
    pending: int = 0
    trail: Trail = Trail()


class History(OrderHistory):
    """Two unnamed serial sources. Keep the evidence on its own feasible path.

    A prior client return constrains the earlier allocation only. Inherited
    returned() preserves the trail and never backfills a missing status.
    """
    def __init__(self):
        super().__init__()
        self.states = {(_Lane(), _Lane())}

    def additions(self, notice=None):
        if self.reason or self.open is None:
            return Additions(), Additions()
        verb, key, paths = self.open
        method = 'POST' if verb else 'GET'
        some = [0, 0, 0]
        every = [Q3, Q1, Q3]
        for state, index, _ in paths:
            row = extensions(state[index].trail, self.last, method, key // COUNT, notice)
            for i, bit in enumerate(row):
                some[i] |= bit
                every[i] &= bit
        return Additions(*some), Additions(*every) if paths else Additions()

    def closed(self, status):
        if self.open is None or (status is not None and not status_ok(status)):
            return self.stop('status')
        verb, key, paths = self.open
        self.open = None
        method = 'POST' if verb else 'GET'
        service, kind = divmod(key, COUNT)
        event = outcome(method, kind, status)
        mark = 0 if status is None else 1 if 200 <= status < 300 else 2
        updated = set()
        for state, index, previous in paths:
            history = (*previous, (verb, mark, key))[-DEPTH:]
            trace = advance(state[index].trail, self.last, method, service, event)
            updated.add(append(state, index, _Lane(history, self.last, status or -1, trace)))
            if len(updated) > self.capacity:
                return self.stop('capacity')
        self.states = updated
        return True


class BoundHistory:
    """Companion to GroupHistory, taking only immutable, verified per-line rows.

    The upstream adapter supplies the verified line at close, including
    for new aliases, and a matched bit or None. Never use a requested
    alias to update an earlier forecast. A mixed tick erases that line's proof.
    """
    def __init__(self):
        self.last = -1
        self.trails = (Trail(), Trail())

    def additions(self, at, lane, method, service, notice=None):
        if (type(lane) is not int or lane not in (0, 1)
                or not _index(at) or at <= self.last):
            return Additions()
        return extensions(self.trails[lane], at, method, service, notice)

    def close(self, at, rows):
        if not _index(at) or at <= self.last or type(rows) is not tuple or not rows:
            raise ValueError('invalid group')
        updated = list(self.trails)
        seen = set()
        for lane, method, service, event in rows:
            if type(lane) is not int or lane not in (0, 1):
                raise ValueError('unbound operation')
            trail = advance(self.trails[lane], at, method, service, event)
            updated[lane] = Trail() if lane in seen else trail
            seen.add(lane)
        self.trails = tuple(updated)
        self.last = at
