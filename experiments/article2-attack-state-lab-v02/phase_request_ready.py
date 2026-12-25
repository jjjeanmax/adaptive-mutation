"""Passive request observer with versioned preparation between tick groups.

Single serialized owner and fixed models, as in Observer. Capture version
when binding the invocation and supply it unchanged at lookup. The token
is local to this object and process. It does not certify external liveness.
"""
from typing import NamedTuple
from phase_request_observer import Answer, Observer, Query
from phase_request_partial import resolve
from phase_request_transition import candidate


class View(NamedTuple):
    resources: frozenset
    answers: tuple


def view(partial, rows, log, limit):
    # The only comparison involving the current object is membership in
    # these rows. prior_reads compares previous resources with one another.
    seen = frozenset(obj for _,obj,_ in rows)
    fresh = max(seen,default=-1)+1
    repeat = next(iter(seen),fresh)
    results = []
    for method in ('GET','POST'):
        for obj in (fresh,repeat):
            q = Query('proxy','proxy',obj,method)
            out = resolve(partial.model,partial.extra,rows,q)
            lab = out.possible
            safe,reason = out.guarded,out.reason
            if lab.bit_count()>1:
                proposal = candidate(log,q,limit)
                if proposal and proposal & lab:
                    lab = proposal
                    if reason=='observed':
                        safe,reason = out.possible|1,'purpose_unverified'
            results.append(Answer(safe,lab,out.possible,reason))
    return View(seen,tuple(results))


class PreparedObserver(Observer):
    def __init__(self,model,extra,*,limit=12):
        super().__init__(model,extra,limit=limit)
        self._empty = view(self.partial,(),(),limit)
        self._views = {}
        self._version = object()

    @property
    def version(self):
        return self._version

    def decide(self,tick,observed,current,*,live,version=None):
        h = self.partial.binding
        if not (version is self._version and version is not None
                and self.valid and h.valid and self.transition.valid and live is True
                and type(tick) is int and tick>h.last
                and type(observed) is Query and type(current) is Query):
            return Answer()
        call,sid,obj,method = observed
        if not (type(call) is type(current.request) is str and
                type(sid) is type(current.before) is str and
                type(obj) is type(current.resource) is int and
                type(method) is type(current.method) is str and observed==current
                and 0<len(call)<=128 and not call.isspace()
                and 0<len(sid)<=128 and not sid.isspace()
                and obj>=0 and method in ('GET','POST')):
            return Answer()
        pending = self.pending
        if sid in h.closed or call in h.requests or call in pending or (pending and tick!=self.tick):
            return Answer()
        pending[call] = observed
        self.tick = tick
        cached = self._views.get(sid,self._empty)
        return cached.answers[2*(method=='POST')+(obj in cached.resources)]

    def finish(self,tick,group,*,complete):
        # Withdraw every outstanding token before mutating either history.
        ready = self._version is not None
        self._version = None
        if not ready or not super().finish(tick,group,complete=complete):
            self.valid = False
            return False
        touched = dict.fromkeys(k for item,_ in group for k in (item.query.before,item.after))
        for sid in touched:
            if sid in self.partial.binding.closed:
                self._views.pop(sid,None)
            else:
                self._views[sid] = view(self.partial,tuple(self.partial.rows[sid]),
                                        tuple(self.transition.log[sid]),self.limit)
        self._version = object()
        return True
