"""Passive evidence from an earlier version of one independently bound task.

Only a *possible* routine explanation is added. No automatic authorization.
Use one cursor per task in a trusted, serial observation stream. IDs are local
to that task, resources numbered in order of first appearance. The caller
must supply a trustworthy task key and pin the version before the first call.
"""
from typing import NamedTuple
from phase_request_history import ALL, key, query_ok


class Template(NamedTuple):
    task: str
    version: str
    registered: int
    expires: int
    steps: tuple


def valid(t):
    if not (type(t) is Template and key(t.task) and key(t.version)
            and type(t.registered) is int and type(t.expires) is int
            and 0 <= t.registered < t.expires
            and type(t.steps) is tuple and t.steps):
        return False
    count = 0
    for row in t.steps:
        if not (type(row) is tuple and len(row) == 3
                and type(row[0]) is str and row[0] in ('GET', 'POST')
                and type(row[1]) is int and 0 <= row[1] <= count
                and type(row[2]) is int and 100 <= row[2] <= 599):
            return False
        count += row[1] == count
    return True


def include(mask, supported):
    if type(mask) is not int or not 1 <= mask <= ALL:
        return ALL
    return (mask | 1) if supported is True else mask


class Prefix:
    """Check a request first. Its result may affect only later requests.

    For flexible matching only consecutive identical completed GETs count as
    one step. If two adjacent steps differ only in outcome, both alignments
    stay possible until the current outcome is observed.
    """
    def __init__(self, doc, task, version, *, flexible=False):
        self.live = (valid(doc) and key(task) and key(version)
                     and (doc.task, doc.version) == (task, version)
                     and type(flexible) is bool)
        self.doc = doc
        self.flexible = flexible
        self.index = 0
        self.pending = None
        self.last = -1
        self.line = None
        self.seen = set()

    def _stop(self):
        self.live = False
        self.pending = None
        return False

    def begin(self, tick, q):
        if not (self.live and self.pending is None and type(tick) is int
                and self.doc.registered < tick < self.doc.expires and self.last < tick
                and query_ok(q) and self.line in (None, q.before) and q.request not in self.seen):
            return self._stop()
        steps = self.doc.steps
        i = self.index
        repeat = self.flexible and i > 0 and q.method == 'GET' and steps[i-1][:2] == (q.method, q.resource)
        new = i < len(steps) and steps[i][:2] == (q.method, q.resource)
        if not (new or repeat):
            return self._stop()
        self.pending = q
        self.last = tick
        self.seen.add(q.request)
        self.line = q.before
        return True

    def finish(self, q, status):
        if not (self.live and self.pending is not None and query_ok(q) and q == self.pending
                and type(status) is int and 100 <= status <= 599):
            return self._stop()
        self.pending = None
        row = (q.method, q.resource, status)
        steps = self.doc.steps
        i = self.index
        if self.flexible and q.method == 'GET' and i > 0 and steps[i-1] == row:
            return True
        if i >= len(steps) or steps[i] != row:
            return self._stop()
        i += 1
        if self.flexible and q.method == 'GET':
            while i < len(steps) and steps[i] == row:
                i += 1
        self.index = i
        return True
