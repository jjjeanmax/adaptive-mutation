"""An equivalent in-process read on a prepared table for one executor."""
from phase_request_history import Query, ALL, LIMIT
from phase_request_precompute import Prepared


class LocalRead(Prepared):
    __slots__ = ()

    def read(self,tick,observed,active,start,now,*,live):
        h = self._history
        if not (self._ready and h.valid and live is True
                and type(tick) is int and tick>h.last
                and type(start) is int and type(now) is int and 0<=start<=now<start+LIMIT
                and type(observed) is Query and type(active) is Query):
            return ALL
        call,sid,obj,method = observed
        # Both sets of field types must be checked before invoking equality.
        # Once corresponding primitives compare equal only one bounds check is needed.
        if not (type(call) is type(active.request) is str and
                type(sid) is type(active.before) is str and
                type(obj) is type(active.resource) is int and
                type(method) is type(active.method) is str and observed==active
                and 0<len(call)<=128 and not call.isspace()
                and 0<len(sid)<=128 and not sid.isspace()
                and obj>=0 and method in ('GET','POST')):
            return ALL
        pending = self._pending
        if sid in h.closed or call in h.requests or call in pending or (pending and tick!=self._tick):
            return ALL
        pending[call] = observed
        self._tick = tick
        cached = self._views.get(sid,self._empty)
        return cached.masks[2*(method=='POST')+(obj in cached.resources)]
