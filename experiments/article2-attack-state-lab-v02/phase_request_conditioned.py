"""Passive two-caller phase hypotheses with a current-only routing key.

No actor roles, identities or phase labels are classification features. Use
only with a trusted, complete stream in one namespace. The key denotes a
service chain, not permission, task intent, or a confirmed incident.
"""
from functools import lru_cache
from typing import NamedTuple

from phase_request_history import ALL, HISTORY, Completion, key, query_ok
from phase_request_prefixes import Lane, hypothesis, status_ok
from phase_request_switch import updated


class Options(NamedTuple):
    # A zero slot is internal and means that this owner is incompatible.
    left: int = 0
    right: int = 0

    def choose(self, owner=None):
        """A missing hint uses the union. An impossible hint invalidates it."""
        if owner is None:
            return (self.left | self.right) or ALL
        if type(owner) is not int or owner not in (0, 1):
            return ALL
        return self[owner] or ALL


def begin_options(tracker, tick, method, resource, service):
    """Call in place of Prefixes.begin. Never constrain subsequent histories."""
    choice = tracker.begin(tick, method, resource, service)
    if choice.reason != 'available':
        return Options()
    masks = [0, 0]
    for state in tracker.states:
        for i, lane in enumerate(state):
            if lane.pending is None and masks[i] != ALL:
                masks[i] |= tracker.predict(lane, method, resource, service)
    out = Options(*masks)
    if out.choose() != choice.mask:
        tracker.retire('inconsistent')
        return Options()
    return out


class Route(NamedTuple):
    options: Options = Options()
    index: int | None = None

    def mask(self):
        # New before key may be a rotation from this very batch.
        return ALL if self.index is None else self.options.choose(self.index)


class ServerHistory:
    """Two serial lineages with grouped observations and key rotation.

    begin receives (Query, opaque_service) pairs. No status or new alias is
    visible until finish receives all completions in original log order.
    Never reuse a namespace or an alias for an unrelated caller. A broken
    contract retires this instance. Never actuates.
    """
    def __init__(self, model, extra, *, capacity=8192):
        if type(capacity) is not int or not 1 <= capacity <= 65536:
            raise ValueError('invalid alias limit')
        self.capacity = capacity
        self.links = {}
        self.closed = set()
        self.requests = set()
        self.lanes = [Lane(), Lane()]
        self.last = -1
        self.pending = None
        self.reason = None

        @lru_cache(maxsize=2048)
        def predict(lane, method, obj, service):
            return hypothesis(model, extra, lane, method, obj, service)
        self.predict = predict

    def retire(self, reason='gap'):
        self.reason = self.reason or reason
        self.links.clear()
        self.closed.clear()
        self.requests.clear()
        self.lanes = [Lane(), Lane()]
        self.pending = None
        self.predict.cache_clear()
        return False

    def begin(self, tick, calls):
        if type(calls) is not tuple or not calls:
            self.retire('invalid')
            return ()
        if (self.reason or self.pending is not None or type(tick) is not int or tick <= self.last
                or len(calls) > 4096 or len(calls) + len(self.requests) > 65536
                or not all(type(c) is tuple and len(c) == 2 and query_ok(c[0])
                           and c[0].before not in self.closed and c[0].request not in self.requests
                           and type(c[1]) is int and c[1] >= 0 for c in calls)
                or len({q.request for q, _ in calls}) != len(calls)):
            self.retire('invalid')
            return (Route(),) * len(calls)
        self.pending = calls
        self.last = tick
        return tuple(Route(Options(*(self.predict(lane, q.method, q.resource, service)
                                     for lane in self.lanes)), self.links.get(q.before))
                     for q, service in calls)

    def finish(self, completions, *, complete):
        if (self.reason or self.pending is None or complete is not True
                or type(completions) is not tuple or len(completions) != len(self.pending)):
            return self.retire('incomplete')
        for (q, service), c in zip(self.pending, completions, strict=True):
            if (type(c) is not Completion or not query_ok(c.query) or c.query != q
                    or not key(c.after) or type(c.observed) is not bool
                    or not status_ok(c.status)):
                return self.retire('mismatch')
            self.requests.add(q.request)
            if q.before in self.closed or (q.before != c.after and c.after in self.links):
                return self.retire('conflict')
            if q.before != c.after:
                self.closed.add(q.before)
            if q.before not in self.links:
                index = len(set(self.links.values()))
                if index > 1:
                    return self.retire('third lineage')
                self.links[q.before] = index
            lane_id = self.links[q.before]
            if self.links.setdefault(c.after, lane_id) != lane_id:
                return self.retire('conflict')
            if len(self.links) > self.capacity:
                return self.retire('capacity')
            lane = self.lanes[lane_id]
            bit = int(not 200 <= c.status < 300) if c.observed else None
            row = (2 * int(q.method == 'POST'), q.resource, bit)
            self.lanes[lane_id] = Lane((lane.history + (row,))[-HISTORY:],
                                       updated(lane.last, service, q.method))
        self.pending = None
        return True
