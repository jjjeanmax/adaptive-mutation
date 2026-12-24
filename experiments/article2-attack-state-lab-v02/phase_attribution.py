"""Passive two-source attribution before constructing per-task phase histories.

Per-session, single-writer epochs. The dispatcher supplies the admission,
a separate execution log supplies the observed owner. Their independence
and clock synchronisation must be verified outside this module.
"""
from typing import NamedTuple


class Stamp(NamedTuple):
    session: str
    task: str
    call: str
    seen: int


class Route(NamedTuple):
    task: str | None
    reason: str


def valid(value):
    return type(value) is str and bool(value.strip())


def time_ok(value):
    return type(value) is int and value >= 0


class Attribution:
    """One-use event keys in one bounded observation epoch.

    The consumer requests an assignment exactly once per call. The time
    of the admission must be no later than execution. Arrival of the
    second source can be later, but must precede the observation cut.
    An unresolved call stays unresolved. No retrospective backfill.
    """
    def __init__(self, session, tasks):
        if (not valid(session) or type(tasks) is not tuple or not tasks
                or not all(valid(name) for name in tasks) or len(set(tasks)) != len(tasks)):
            raise ValueError('invalid session roster')
        self.session = session
        self.tasks = frozenset(tasks)
        self.closed = set()
        self.until = {}
        self.last = 0

    def retire(self, task, at):
        if task not in self.tasks or task in self.until or not time_ok(at) or at < self.last:
            raise ValueError('invalid closure')
        self.until[task] = at
        self.last = at

    def assign(self, call, start, cut, admission, execution):
        if not valid(call) or not time_ok(cut) or cut < self.last:
            raise ValueError('invalid request')
        self.last = cut
        if call in self.closed:
            return Route(None, 'reused')
        self.closed.add(call)
        if not time_ok(start) or start >= cut:
            return Route(None, 'invalid_start')
        if admission is None or execution is None:
            return Route(None, 'missing')
        for s in (admission, execution):
            if (type(s) is not Stamp or not time_ok(s.seen) or not valid(s.session)
                    or not valid(s.task) or not valid(s.call)):
                return Route(None, 'invalid_record')
            if s.seen >= cut:
                return Route(None, 'late')
            if s.session != self.session or s.call != call or s.task not in self.tasks:
                return Route(None, 'scope')
            if s.task in self.until:
                return Route(None, 'retired')
        if admission.seen > start or execution.seen < start:
            return Route(None, 'clock')
        if admission.task != execution.task:
            return Route(None, 'conflict')
        return Route(admission.task, 'matched')
