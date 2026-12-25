"""Passive hypotheses for changes in activity on a server-bound lineage.

This module does not claim that a sequence proves the purpose of a task.
The checked mask remains available. The conditional field is experimental.
One trusted serialized caller per namespace, no action and no network I/O.
"""
from typing import NamedTuple
from time import perf_counter_ns
from phase_request_checked import receive
from phase_request_history import ALL, LIMIT, query_ok, Completion, key
from phase_request_observer import combine
from phase_request_ready import PreparedObserver
from phase_request_switch import Switches


class Observation(NamedTuple):
    service: int
    resource: int
    method: str
    witness: str | None
    success: bool | None
    failed: bool


class Result(NamedTuple):
    checked: int = ALL
    pair: int = ALL
    conditional: int = ALL
    supported: bool = False


WINDOW = 96


def prepare(rows):
    """What can the *next* verb mean, conditional on continuity of work?

    Rows are completed observations of one service on the same lineage.
    Never infer a successful check or onward delivery from missing evidence.
    A known failure after the anchor cancels this hypothesis. Absence of
    a primary status for ordinary reads is allowed, as quantified separately.
    """
    end = next((k for k in range(len(rows)-1,-1,-1)
                if rows[k].witness=='auth' and rows[k].success is True),-1)
    if end<3:
        return None,None
    anchor = rows[end-3:end+1]
    if (any(r.method!='POST' or r.witness!='auth' or r.resource!=anchor[0].resource
            for r in anchor) or any(r.success is not False for r in anchor[:3])):
        return None,None
    tail = rows[end+1:]
    if any(r.failed or r.witness=='auth' for r in tail):
        return None,None
    i = next((k for k,r in enumerate(tail) if r.method!='GET'),len(tail))
    if any(r.witness is not None for r in tail[:i]):
        return None,None
    if i==len(tail):
        return 8,None
    if i<2 or len({r.resource for r in tail[:i]})<2:
        return None,None
    posts = tail[i:]
    n = next((k for k,r in enumerate(posts) if r.method!='POST'),len(posts))
    if any(r.method!='GET' or r.witness!='flow' or r.success is not True for r in posts[n:]):
        return None,None
    if n<4 or posts[0].resource==posts[1].resource:
        return None,None
    for j,r in enumerate(posts[:n]):
        if (r.resource!=posts[j%2].resource or
                (j%2 and (r.witness!='flow' or r.success is not True)) or
                (not j%2 and r.witness is not None)):
            return None,None
    # The next read must follow complete pairs. A POST must continue the pair.
    return (32 if n%2==0 else None,
            posts[n%2].resource if n==len(posts) else None)


class Sequence:
    """Precompute between whole ticks, including opaque key rotation."""
    def __init__(self, model, extra):
        self.base = Switches(PreparedObserver(model,extra))
        self.version = self.base.version
        self.rows = {}
        self.prepared = {}
        self._bound = {}
        self.pending = {}
        self.valid = True

    def _consistent(self,sid):
        b = self.base
        known = sid in b.owner.partial.binding.known
        stores = (self.rows,self.prepared,b.history,b.owner._views,self._bound)
        if any(type(d) is not dict or (sid in d)!=known for d in stores):
            return False
        if not known:
            return True
        prior = self.rows[sid]
        saved = self.prepared[sid]
        h = b.history[sid]
        bound = self._bound[sid]
        return (type(bound) is tuple and len(bound)==4 and bound[0] is prior
                and bound[1] is saved and bound[2] is h and bound[3] is b.owner._views[sid]
                and type(prior) is tuple and 0<len(prior)<=WINDOW
                and type(saved) is tuple and len(saved)==3 and saved[0] is prior
                and type(prior[-1]) is Observation and type(h) is tuple and len(h)==2
                and type(h[0]) is int and prior[-1].service==h[0])

    def read(self,version,tick,q,current,start,live,recipient,active,opened,still_live,
             service,actual_service):
        b = self.base
        if not (self.valid and self.version is version and version is b.version
                and version is not None and type(start) is type(opened) is int
                and 0<=start==opened and start<=perf_counter_ns()<start+LIMIT
                and type(tick) is int and query_ok(q) and query_ok(current) and query_ok(active)
                and live is True and still_live is True and q==current==active
                and recipient is b.owner and type(service) is type(actual_service) is int
                and service==actual_service and service>=0):
            self.valid = False
            return Result()
        if not self._consistent(q.before):
            self.valid = False
            return Result()
        prior = self.rows.get(q.before)
        saved = self.prepared.get(q.before)
        m = receive(b,version,tick,q,current,start,live,recipient,active,opened,still_live,
                    service,actual_service)
        if not b.valid or b.owner.pending.get(q.request) is not q:
            self.valid = False
            return Result()
        self.pending[q.request] = (q,service,prior)
        target = None
        if prior and prior[-1].service==service and m.bit_count()>1:
            if q.method=='GET':
                target = saved[1]
            elif saved[2]==q.resource:
                target = 16
        if target and target & m:
            # Both reductions are diagnostics. Only checked is public.
            out = Result(m,target|1,target,True)
        else:
            out = Result(m,m,m,False)
        return out if start<=perf_counter_ns()<start+LIMIT else Result()

    def finish(self,tick,group,*,complete):
        b = self.base
        if not (self.valid and self.version is b.version and b.version is not None
                and type(group) is tuple and all(type(pair) is tuple and len(pair)==2
                  and type(pair[0]) is Completion and query_ok(pair[0].query)
                  and key(pair[0].after) for pair in group)):
            self.valid = False
            return False
        if (type(b.pending) is not dict or type(b.owner.pending) is not dict
                or type(self.pending) is not dict
                or any(type(v) is not tuple or len(v)!=3 or not query_ok(v[0])
                       or type(v[1]) is not int for v in self.pending.values())
                or self.pending.keys()!=b.pending.keys()
                or self.pending.keys()!=b.owner.pending.keys()
                or any(b.owner.pending[k] is not q or type(b.pending[k]) is not int
                       or b.pending[k]!=s or not self._consistent(q.before)
                       or self.rows.get(q.before) is not prior
                       for k,(q,s,prior) in self.pending.items())):
            self.valid = False
            return False
        services = b.pending.copy()
        self.version = None
        if not b.finish(tick,group,complete=complete):
            self.valid = False
            return False
        for item,other in group:
            q = item.query
            s = services[q.request]
            prior = self.rows.pop(q.before,())
            self.prepared.pop(q.before,None)
            self._bound.pop(q.before,None)
            if prior and prior[-1].service!=s:
                prior = ()
            main,w = combine(item,other,tick)
            failed = ((not main.observed and item.observed) or
                      (main.observed and not 200<=main.status<300))
            r = Observation(s,q.resource,q.method,w.witness,w.success,failed)
            seq = (*prior[-(WINDOW-1):],r)
            self.rows[item.after] = seq
            self.prepared[item.after] = (seq,*prepare(seq))
            if item.after in b.owner._views:
                self._bound[item.after] = (seq,self.prepared[item.after],b.history[item.after],
                                           b.owner._views[item.after])
        self.pending.clear()
        self.version = b.version
        return True
