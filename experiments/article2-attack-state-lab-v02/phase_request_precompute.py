"""Prepare four hypotheses per history before the next request is known.

One executor, one namespace, one ordered stream. Its owner passes the active
invocation at lookup. Never dispatch an action or reuse this answer later.
The local caller must enforce the response deadline as well.
"""
from typing import NamedTuple
from phase_request_run import RunHistory, estimate
from phase_request_history import Query, ALL, features, query_ok, LIMIT
from phase_request_run import prior_reads


class Choices(NamedTuple):
    resources: frozenset
    masks: tuple


def choices(rows, model, extra):
    """Resource identities matter only by membership in the previous 48."""
    seen = frozenset(k for _,k in rows)
    # Representatives must never collide with an observed new object.
    new = max(seen,default=-1)+1
    old = next(iter(seen),new)
    masks = []
    for method in ('GET','POST'):
        for obj in (new,old):
            q = Query('unused','unused',obj,method)
            x = features(rows,q),prior_reads(rows,q)
            masks.append(estimate(model,extra,x).phases)
    return Choices(seen,tuple(masks))


class Prepared:
    """No clock or new request fields enter the background computation."""
    def __init__(self, model, extra):
        self._model = model
        self._extra = extra
        self._history = RunHistory('lineage')
        self._empty = choices((),model,extra)
        self._views = {}
        self._pending = {}
        self._tick = -1
        self._ready = True

    def read(self, tick, observed, active, start, now, *, live):
        h = self._history
        if not (self._ready and h.valid and live is True and type(tick) is int
                and tick > h.last and type(start) is int and type(now) is int
                and 0 <= start <= now < start+LIMIT and query_ok(observed)
                and query_ok(active) and observed==active):
            return ALL
        q = observed
        if (q.before in h.closed or q.request in h.requests or q.request in self._pending
                or (self._pending and tick!=self._tick)):
            return ALL
        self._pending[q.request] = q
        self._tick = tick
        cached = self._views.get(q.before,self._empty)
        return cached.masks[2*(q.method=='POST')+(q.resource in cached.resources)]

    def commit(self, tick, group, *, complete):
        # A failed/incomplete update cannot leave stale cached values active.
        if not self._ready:
            return False
        self._ready = False
        h = self._history
        h.commit(tick,group,complete=complete)
        if not h.valid:
            return False
        if self._pending and (tick!=self._tick or
                              not set(self._pending.values()).issubset({e.query for e in group})):
            return False
        for key in {k for e in group for k in (e.query.before,e.after)}:
            if key in h.closed:
                self._views.pop(key,None)
            else:
                self._views[key] = choices(h.log[key],self._model,self._extra)
        self._pending.clear()
        self._ready = True
        return True
