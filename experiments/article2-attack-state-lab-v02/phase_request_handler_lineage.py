"""Issue passive predictions in groups, before any outcome in that group.

One instance per trusted namespace, up to two serial server lineages. The
adapter guarantees a complete registration group in service order, with
authenticated bindings. Neither a session nor a route establishes intent.
"""
from typing import NamedTuple

from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, status_ok
from phase_request_handler_history import (COUNT, HandlerPhase, signature)
from phase_request_history import key


class Request(NamedTuple):
    request: str
    before: str
    method: str
    service: int
    kind: int


class Finish(NamedTuple):
    request: str
    after: str
    status: int | None


VIEWS = ('linked','hidden','session')
EMPTY = (ALL,)*6


class Lineage:
    def __init__(self,model):
        self.model = HandlerPhase(model)
        self.live = {}
        self.retired = set()
        self.requests = set()
        self.tick = -1
        self.pending = None
        self.reason = None

    def stop(self,reason):
        self.reason = self.reason or reason
        self.pending = None
        return False

    def _active(self,state):
        return () if not state or self.tick-state[0]>GAP else state[1]

    def _issue(self,q):
        def vector(history):
            return signature(history,q.method,q.service,q.kind)

        def pair(x,y=None):
            options = {(vector(x),None if y is None else vector(y))}
            return self.model.decisions(options,q.kind)[1:3]

        # A new key may have been issued earlier within this same coarse tick.
        # Neither its predecessor nor its first response can enter this estimate.
        state = self.live.get(q.before)
        if state is None and self.live:
            own = (ALL,ALL)
        else:
            own = pair(self._active(state))
        session = pair(self._active((state[0],state[2])) if state else ())
        # The hidden view must not use a signal derived from q.before.
        candidates = [self._active(v) for v in self.live.values()]
        unseen = pair(*(candidates+[(),()])[:2])
        return own+unseen+session

    def issue(self,tick,group):
        if type(group) is not tuple or not 1<=len(group)<=4096:
            self.stop('size')
            return ()
        if (self.reason or self.pending is not None or type(tick) is not int or tick<=self.tick
                or any(type(q) is not Request or not key(q.request) or not key(q.before)
                       or q.before in self.retired or q.request in self.requests
                       or type(q.method) is not str or q.method not in METHOD
                       or type(q.service) is not int or q.service<0
                       or type(q.kind) is not int or not 0<=q.kind<COUNT for q in group)
                or len({q.request for q in group})!=len(group)):
            self.stop('intake')
            return (EMPTY,)*len(group)
        self.tick = tick
        self.pending = group
        return tuple(self._issue(q) for q in group)

    def commit(self,closed):
        if (self.reason or not self.pending or type(closed) is not tuple
                or len(closed)!=len(self.pending)):
            return self.stop('order')
        for q,f in zip(self.pending,closed,strict=True):
            if (type(f) is not Finish or not key(f.request) or f.request!=q.request
                    or not key(f.after) or q.before in self.retired or f.after in self.retired
                    or (f.status is not None and not status_ok(f.status))
                    or (f.after!=q.before and f.after in self.live)):
                return self.stop('binding')
            self.requests.add(q.request)
            state = self.live.pop(q.before,None)
            linked = self._active(state)
            same = self._active((state[0],state[2])) if state else ()
            mark = 0 if f.status is None else (1 if 200<=f.status<300 else 2)
            signal = METHOD[q.method],mark,q.service*COUNT+q.kind
            same = (*same,signal)[-DEPTH:]
            if f.after!=q.before:
                self.retired.add(q.before)
                same = ()
            self.live[f.after] = self.tick,(*linked,signal)[-DEPTH:],same
            if len(self.live)>2:
                return self.stop('capacity')
        self.pending = None
        return True
