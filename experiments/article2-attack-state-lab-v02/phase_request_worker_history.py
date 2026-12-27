"""Passive two-task inference at the numerical worker which performs a request.

One bounded, trusted scheduler per session. The service adapter authenticates
registration keys, clock domain and completion order. This module cannot
establish who initiated a session or why. A task means an immutable lane here.
No active decisions, network access or outcome labels.
"""
from threading import current_thread
from typing import NamedTuple

from phase_request_history import key
from phase_request_handler_history import COUNT, FORWARD
from phase_request_two_lines import DEPTH, GAP, METHOD, status_ok
from phase_request_task_intake import UNKNOWN, operation
from phase_request_relative_span import update, extend
from phase_request_prior_transfer import AMBIGUOUS, CROSS


class Call(NamedTuple):
    token: str
    before: str
    method: str
    service: int
    kind: int


class Result(NamedTuple):
    token: str
    after: str
    status: int | None
    joined: bool


class Seen(NamedTuple):
    token: str
    after: str
    stamp: int


class Work(NamedTuple):
    call: Call
    claimed: int
    confirmed: int
    context: tuple


def _lane(i):
    return type(i) is int and i in (0, 1)


class Receiver:
    """A fixed worker for a lane or the unassigned queue (-1).

    Only its thread may consume the exact immutable work object once. Use a
    single producer and never post another group while a worker is running.
    """
    def __init__(self, lane, model):
        if type(lane) is not int or lane not in (-1, 0, 1):
            raise ValueError('worker lane')
        self.thread = current_thread()
        self.lane = lane
        self.model = model
        self.pending = {}
        self.posted = set()

    def post(self, item):
        if (type(item) is not Work or type(item.call) is not Call
                or not key(item.call.token) or item.call.token in self.posted):
            raise ValueError('expected one item per token')
        self.posted.add(item.call.token)
        self.pending[item.call.token] = item

    def choose(self, token, item, *, guarded=True):
        if current_thread() is not self.thread or not key(token):
            return UNKNOWN
        original = self.pending.pop(token, None)
        if original is None or original is not item or type(guarded) is not bool:
            return UNKNOWN
        lane = item.claimed
        if not _lane(lane) or (guarded and (not _lane(item.confirmed)
                              or lane != item.confirmed or lane != self.lane)):
            return UNKNOWN
        context = item.context[lane]
        if context is None:
            return UNKNOWN
        past, series, transfer = context
        q = item.call
        pair = extend(self.model.infer(past, q.method, q.service, q.kind), series)
        if pair[0] == AMBIGUOUS and transfer and q.method == 'POST' and q.kind == FORWARD:
            return CROSS, pair[1]
        return pair


class GroupHistory:
    """Commit in service order only after all choices in a timestamp group.

    Creation of an alias is confirmed by its own earlier client receipt.
    Continued use of the same alias does not require reissuing it. Receipts
    expire upon rotation, even when the previous key was never confirmed.
    """
    def __init__(self):
        self.live = {}
        self.retired = set()
        self.seen = set()
        self.past = [(), ()]
        self.last = [-1, -1]
        self.series = [None, None]
        self.transfer = [None, None]
        self.tick = -1
        self.pending = ()
        self.broken = False

    def _stop(self):
        self.broken = True
        self.pending = ()
        raise ValueError('invalid session stream')

    def issue(self, at, calls, receipts, swaps=frozenset()):
        if (self.broken or self.pending or type(at) is not int or at <= self.tick
                or type(calls) is not tuple or not 1 <= len(calls) <= 4096
                or type(receipts) is not tuple or type(swaps) is not frozenset):
            self._stop()
        for r in receipts:
            if (type(r) is not Seen or not key(r.token) or not key(r.after)
                    or type(r.stamp) is not int or not 0 <= r.stamp < at):
                self._stop()
            entry = self.live.get(r.after)
            if entry is not None and r.token == entry[1] and r.stamp >= entry[2]:
                self.live[r.after] = (*entry[:3], True)
        lanes = []
        verbs = [[], []]
        for q in calls:
            if (type(q) is not Call or not key(q.token) or q.token in self.seen
                    or not key(q.before) or q.before in self.retired
                    or not operation(q.method, q.service, q.kind)):
                self._stop()
            self.seen.add(q.token)
            e = self.live.get(q.before)
            lanes.append(e)
            if e is not None:
                verbs[e[0]].append(q.method)
        if swaps and not swaps.issubset({q.token for q in calls}):
            self._stop()
        self.tick = at
        self.pending = calls
        work = []
        complete = None not in lanes
        for q, e in zip(calls,lanes):
            claimed = e[0] if e else -1
            if q.token in swaps and claimed >= 0:
                claimed = 1 - claimed
            confirmed = e[0] if e and e[3] else -1
            # Context only for the claimed worker. Never visit a second history
            # on a missing or unconfirmed assignment to guess a fallback.
            view = [None, None]
            if claimed >= 0 and self.last[claimed] >= 0:
                k = claimed
                history = self.past[k] if at - self.last[k] <= GAP else ()
                block = verbs[k]
                span = (update(self.series[k],q.method,at)
                        if complete and all(v == q.method for v in block) else None)
                prev = self.transfer[k]
                prior = complete and prev is not None and 0 < at-prev <= GAP and len(block) == 1
                view[k] = (history, span, prior)
            work.append(Work(q,claimed,confirmed,tuple(view)))
        return tuple(work)

    def close(self, results):
        if (self.broken or not self.pending or type(results) is not tuple
                or len(results) != len(self.pending)):
            self._stop()
        grouped = [[], []]
        at = self.tick
        for q,r in zip(self.pending,results):
            if (type(r) is not Result or not key(r.token) or r.token != q.token
                    or not key(r.after) or q.before in self.retired or r.after in self.retired
                    or (r.status is not None and not status_ok(r.status))
                    or type(r.joined) is not bool):
                self._stop()
            entry = self.live.pop(q.before, None)
            lane = entry[0] if entry else len(self.live)
            if lane > 1 or r.after in self.live:
                self._stop()
            if r.after != q.before:
                self.retired.add(q.before)
            if entry is None or r.after != q.before:
                entry = (lane, q.token, at, False)
            self.live[r.after] = entry
            grouped[lane].append((q,r))
        for lane,items in enumerate(grouped):
            if not items:
                continue
            if at - self.last[lane] > GAP:
                self.past[lane] = ()
            self.last[lane] = at
            verb = items[0][0].method
            self.series[lane] = (update(self.series[lane],verb,at)
                                 if all(q.method == verb for q,_ in items) else None)
            self.transfer[lane] = None
            for q,r in items:
                mark = 0 if r.status is None else 1 if 200 <= r.status < 300 else 2
                row = METHOD[q.method], mark, q.service*COUNT + q.kind
                self.past[lane] = (*self.past[lane],row)[-DEPTH:]
                if (len(items) == 1 and q.method == 'POST' and q.kind == FORWARD
                        and mark == 1 and r.joined):
                    self.transfer[lane] = at
        self.pending = ()
