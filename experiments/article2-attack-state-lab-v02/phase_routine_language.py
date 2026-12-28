"""Passive prefix compatibility for two explicit routine programs.

A trusted adapter delivers serial calls on at most two lines, from the start.
Do not recycle keys. Discard this observer on any adapter error. Hidden kinds
and replies can keep explanations alive, never certify routine intent.
"""
from phase_request_arrival import Call, Result
from phase_request_handler_history import CATALOG, COUNT, DESCRIBE, OPEN, UNKNOWN
from phase_request_history import key
from phase_request_two_lines import ALL, METHOD, status_ok


# State, first service, second service. An unbound service is not an identifier.
FIRST, SECOND, ENTRY, INFO, REGISTER, READ = range(6)
START = frozenset(((FIRST, None, None), (REGISTER, None, None)))


def transitions(states, q, result=None):
    """Match the current call alone, or constrain that match by a completed reply."""
    def accepts(status, rotated=False):
        return result is None or (
            result.status in (None, status) and (result.after != q.before) == rotated)

    s = q.service
    for step, a, b in states:
        if step == REGISTER:
            if q.method == 'POST' and q.kind in (OPEN, UNKNOWN) and a in (None, s):
                if accepts(401):
                    yield REGISTER, s, None
                if accepts(200, True):
                    yield READ, s, None
        elif q.method == 'GET':
            if step == ENTRY:
                if (q.kind in (CATALOG, UNKNOWN) and s != a and b in (None, s)
                        and (accepts(200) or accepts(401))):
                    yield INFO, a, s
            elif step == READ:
                if s == a and q.kind in (CATALOG, UNKNOWN) and accepts(200):
                    yield READ, a, None
            elif a in (None, s) and q.kind in (DESCRIBE, UNKNOWN) and accepts(200):
                yield (SECOND if step == FIRST else ENTRY), s, b


def protect(old, proposed, possible):
    """Return veto-only and additive variants. Neither one declares a new singleton."""
    if (type(possible) is not bool or type(old) is not int or type(proposed) is not int
            or not 1 <= old <= ALL or not (old == proposed or old == ALL and proposed in (2, 8))):
        raise ValueError('inconsistent estimates')
    return (old, proposed | 1) if possible else (proposed, proposed)


class RoutineLanguage:
    def __init__(self):
        self._tick = -1
        self._lines = {}
        self._shadow = {}
        self._opened = set()
        self._seen = set()
        self._past = set()
        self._closed = []
        self._pending = None

    def _commit(self):
        for q, r in self._closed:
            before, after = q.before, r.after
            if (before in self._past or after in self._past or
                    before != after and after in self._lines):
                raise ValueError('reused binding')
            states = self._lines.pop(before, START)
            if before != after:
                self._past.add(before)
            self._lines[after] = frozenset(transitions(states, q, r))
            if len(self._lines) > 2:
                raise ValueError('too many lines')
        self._closed.clear()
        self._opened.clear()
        self._shadow.clear()

    def begin(self, at, q):
        if (type(at) is not int or at < 0 or at < self._tick or self._pending is not None
                or type(q) is not Call or not key(q.token) or not key(q.before)
                or q.token in self._seen or type(q.method) is not str or q.method not in METHOD
                or type(q.service) is not int or q.service < 0
                or type(q.kind) is not int or not 0 <= q.kind < COUNT):
            raise ValueError('invalid call or clock')
        if at > self._tick:
            self._commit()
            self._tick = at
        if q.before in self._past:
            raise ValueError('retired binding')
        self._seen.add(q.token)
        self._pending = q
        # The shadow uses only tied *requests*. A previously unseen key could
        # follow any compatible tied opening. Never join it using a tied reply.
        states = self._shadow.get(q.before, self._lines.get(q.before))
        if states is None:
            states = START | self._opened
        options = frozenset(transitions(states, q))
        if q.method == 'POST':
            self._opened.update(x for x in options if x[0] == READ)
            options = frozenset(x for x in options if x[0] != READ)
        self._shadow[q.before] = options
        return bool(options) and q.method == 'GET'

    def close(self, result):
        q = self._pending
        if (q is None or type(result) is not Result or result.token != q.token
                or not key(result.after) or type(result.joined) is not bool
                or result.status is not None and not status_ok(result.status)
                or len(self._closed) >= 4096):
            raise ValueError('unmatched response')
        self._closed.append((q, result))
        self._pending = None
