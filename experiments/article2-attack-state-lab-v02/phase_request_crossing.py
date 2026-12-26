"""Passive evidence from two successive visible requests to distinct services.

Only after observing a full group do we advance the per-lineage predecessor.
A missing predecessor breaks the comparison. Neither current outcomes nor
current rotations may be used. No assignment of intent from a missing log.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT
from phase_request_series import advance
from phase_request_schedule import Observer as Baseline

PHASE = 2  # singleton q1 in a six-bit phase set


class Forecast(NamedTuple):
    base: int = ALL
    structural: int = ALL
    chosen: int = ALL


class Event(NamedTuple):
    query: object
    service: int | None
    tick: int


class Previous(NamedTuple):
    service: int | None = None
    tick: int = -1

    def append(self, item):
        return Previous(item.service if item.query.method=='GET' else None,item.tick)


FRESH = frozenset((Previous(),))


def interval(past, service, tick):
    """The immediately preceding visible GET must differ in all orderings."""
    if service is None or not past:
        return None
    gaps = []
    for row in past:
        if row.service is None or row.service==service or row.tick>=tick:
            return None
        gaps.append(tick-row.tick)
    return max(gaps)


def narrow(base, elapsed, cutoff):
    if (elapsed is None or base==PHASE or not base & PHASE):
        return Forecast(base,base,base)
    return Forecast(base,PHASE,PHASE if 0<elapsed<=cutoff else base)


class History:
    """Update only with already validated link groups (no cycles or forks)."""
    def __init__(self):
        self.last = {}

    def gap(self, call, tick):
        if call.service is None or call.query.method!='GET':
            return None
        return interval(self.last.get(call.query.before,FRESH),call.service,tick)

    def advance(self, batch, links, tick):
        groups,targets = {},set()
        for link in links:
            call = batch[link.request]
            key = call.query.before
            groups.setdefault(key,[]).append((Event(call.query,call.service,tick),link))
            if link.after!=key:
                targets.add(link.after)
        visited = 0
        for key in groups.keys()-targets:
            paths = self.last.pop(key,FRESH)
            while key in groups:
                visited += 1
                step = advance(paths, tuple(groups[key]))
                if step is None:
                    raise ValueError('inconsistent predecessor')
                after,paths = step
                if after==key:
                    break
                key = after
            self.last[key] = paths
        if visited!=len(groups):
            raise ValueError('cycle in validated links')


class Observer(Baseline):
    """A cutoff of zero disables the time-based refinement."""
    def __init__(self, original, model, parent, limits, cutoff, *, prepared=True):
        if type(cutoff) is not int or not 0<=cutoff<=LIMIT:
            raise ValueError('invalid crossing interval')
        self.past = History()
        self.cutoff = cutoff
        super().__init__(original,model,parent,limits,prepared=prepared)

    def _stop(self):
        self.past.last.clear()
        return super()._stop()

    def begin(self, tick, calls, *, complete):
        outputs = super().begin(tick,calls,complete=complete)
        if not self.valid:
            return (Forecast(),)*len(outputs)
        return tuple(narrow(y.chosen,None if x.query.request in self.missing else
                            self.past.gap(x,tick),self.cutoff)
                     for x,y in zip(self.pending,outputs,strict=True))

    def finish(self, links):
        pending,missing = self.pending,self.missing.copy()
        if not super().finish(links):
            return False
        batch = {x.query.request:x._replace(service=None) if x.query.request in missing else x
                 for x in pending}
        self.past.advance(batch,links,self.last)
        return True
