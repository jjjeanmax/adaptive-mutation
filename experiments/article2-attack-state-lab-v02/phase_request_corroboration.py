"""Passive current-request corroboration in a single verified task version.

No reference interval, clock of the outcome, other task, role, or controller.
The active response schedules are constructed from already closed groups.
They predict the frozen history model, not an authorization or an incident.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT
from phase_request_series import advance
from phase_request_recovery import Receiver
from phase_request_continuity import Observer as Baseline, choose, START as RECENT
from phase_request_bridge import Record


class Forecast(NamedTuple):
    base: int = ALL
    visible: int = ALL
    chosen: int = ALL


UNKNOWN = Forecast()


class Trace(NamedTuple):
    method: str = ''
    since: int = 0
    at: int = 0
    bit: int = ALL
    consecutive: int = 0

    def append(self, rec):
        if rec.missing:
            return self._replace(bit=ALL,consecutive=0)
        method = rec.query.method
        gap = rec.at-self.at
        same = method==self.method and gap<=LIMIT+rec.margin
        count = int(rec.visible.bit_count()==1)
        if count and same and rec.margin<gap<LIMIT-rec.margin and self.bit==rec.visible:
            count = min(self.consecutive+1,3)
        return Trace(method,self.since if same else rec.at,rec.at,rec.visible,count)


NEW = frozenset((Trace(),))


def support(states, limits, margin):
    """Intersection of strict integer validity windows for all feasible orders."""
    vote = method = None
    low, high, count = -1, None, 3
    for s in states:
        if s.consecutive<2 or (vote is not None and (vote!=s.bit or method!=s.method)):
            return None
        vote, method = s.bit, s.method
        count = min(count,s.consecutive)
        low = max(low,s.at+margin)
        stop = s.at+LIMIT-margin
        if vote!=1:
            stop = min(stop,s.since+(3*limits[vote.bit_length()-2]+3)//4-margin)
        high = min(high,stop) if high is not None else stop
    if high is None or high-low<=1:
        return None
    return (low,high,vote,method,count)


def corroborate(base, candidate, window, tick, method):
    if base!=ALL or window is None:
        return base
    low,high,bit,old,_ = window
    if low<tick<high and bit==candidate and bit!=1 and old==method:
        return bit
    return base


def absent(window,tick):
    if window is not None:
        low,high,bit,_,count = window
        if low<tick<high and count>=3:
            return Forecast(ALL,ALL,bit)
    return UNKNOWN


def schedule(pair,method,recent,limits):
    """Compile the two possible 168 outputs and their non-overlapping age ranges."""
    candidate,reserve = pair
    bit = reserve
    if candidate==1 and reserve!=1 and all(r.supports_quiet() for r in recent):
        bit = 1
    expired = bit | 1 | ((bit << 1) & ALL)
    spans = ()
    if bit>1 and bit.bit_count()==1:
        bound = limits[bit.bit_length()-2]
        spans = tuple((r.start+bound,r.end+LIMIT) for r in recent
                      if method==r.method and r.start+bound<=r.end+LIMIT)
    return candidate,Forecast(bit,bit,bit),Forecast(expired,expired,expired),spans


class Observer(Baseline):
    """Kept separate from 168 and 170. Unprepared mode is the reference path."""
    def __init__(self,*args,prepared=True,uncertainty_ns=0):
        if type(uncertainty_ns) is not int or uncertainty_ns<0:
            raise ValueError('bad clock bound')
        super().__init__(*args,prepared=prepared)
        self.margin = 2*uncertainty_ns
        self.traces = {}
        self.windows171 = {}
        self.current = {}

    def _stop(self):
        self.traces.clear()
        self.windows171.clear()
        self.current.clear()
        return super()._stop()

    def begin(self,tick,calls,*,complete):
        # Same complete-group, identity, replay and lifecycle checks as 168.
        values = Receiver.begin(self,tick,calls,complete=complete)
        if not self.valid:
            return (UNKNOWN,)*len(values)
        return values

    def _estimate(self,item):
        req,name,obj,method = item.query
        tick = self.last
        w = self.windows171.get(name)
        if req in self.missing:
            self.votes[req] = self.current[req] = ALL
            return absent(w,tick)
        table = self.ready.get(name)
        if table is None:
            candidate,reserve = self._pair(item)
            base = choose(candidate,reserve,self.recent.get(name,RECENT),
                          tick,method,self.limits).chosen
            out = Forecast(base,base,base)
        else:
            row = table.get(item.service)
            if row is None:
                options = table[None][None]
            else:
                options = row.get(obj)
                if options is None:
                    options = row[-1 if (item.service,obj) in self.objects[name] else None]
            candidate,out,old,spans = options[method=='POST']
            for start,end in spans:
                if start<=tick<=end:
                    out = old
                    break
            base = out.base
        self.votes[req] = candidate
        self.current[req] = base
        if base==ALL:
            v = corroborate(base,candidate,w,tick,method)
            if v!=base:
                return Forecast(base,v,v)
        return out

    def finish(self,links):
        pending, missing = self.pending,self.missing.copy()
        if not super().finish(links):
            return False
        calls = {item.query.request:item.query for item in pending}
        groups,targets = {},set()
        for link in links:
            req = link.request
            q = calls[req]
            rec = Record(q,self.last,self.current.pop(req),req in missing,self.margin)
            groups.setdefault(q.before,[]).append((rec,link))
            self.windows171.pop(q.before,None)
            if link.after!=q.before:
                targets.add(link.after)
        for name in groups.keys()-targets:
            paths = self.traces.pop(name,NEW)
            while name in groups:
                step = advance(paths,tuple(groups[name]))
                if step is None:
                    return self._stop()
                after,paths = step
                if after==name:
                    break
                name = after
            self.traces[name] = paths
            self.windows171[name] = support(paths,self.limits,self.margin)
            # Baseline.finish has now closed both its histories and prepared
            # its equality classes. Only future groups can access this table.
            table = self.ready.get(name)
            if table is not None:
                recent = self.recent[name]
                for row in table.values():
                    for obj,pairs in row.items():
                        row[obj] = tuple(schedule(pair,method,recent,self.limits)
                                         for pair,method in zip(pairs,('GET','POST'),strict=True))
        return True
