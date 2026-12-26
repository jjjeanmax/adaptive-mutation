"""One- and two-observation corroboration before narrowing a q1 candidate.

Carry only baseline votes. A refinement can never certify a later refinement.
Only server-confirmed completion links advance the per-task history.
"""
from typing import NamedTuple
from phase_request_crossing import PHASE, Observer as Crossing
from phase_request_series import advance


class Results(NamedTuple):
    base: int = 63
    one: int = 63
    two: int = 63


class Evidence(NamedTuple):
    query: object
    base: int


class Streak(int):
    def append(self, item):
        return Streak(min(self+1,2) if item.base==PHASE else 0)


class Support:
    def __init__(self):
        self.depth = {}

    def apply(self,key,base,proposal):
        if base==proposal:
            return Results(base,base,base)
        if proposal!=PHASE or not base & PHASE:
            raise ValueError('incompatible proposal')
        depth = min(self.depth.get(key,(0,)))
        return Results(base,proposal if depth>=1 else base,proposal if depth>=2 else base)

    def commit(self,calls,links):
        """One link per request. The owning observer validated all links."""
        groups,targets = {},set()
        for link in links:
            item = calls[link.request]
            key = item.query.before
            groups.setdefault(key,[]).append((item,link))
            if link.after!=key:
                targets.add(link.after)
        visited = 0
        for key in groups.keys()-targets:
            paths = self.depth.pop(key,frozenset((Streak(0),)))
            while key in groups:
                visited += 1
                step = advance(paths,tuple(groups[key]))
                if step is None:
                    raise ValueError('invalid continuation')
                after,paths = step
                if after==key:
                    break
                key = after
            self.depth[key] = paths
        if visited!=len(groups):
            raise ValueError('invalid cycle')


class Observer(Crossing):
    def __init__(self,*args,**kwargs):
        self.support = Support()
        self.pending_votes = {}
        super().__init__(*args,**kwargs)

    def _stop(self):
        self.support.depth.clear()
        self.pending_votes.clear()
        return super()._stop()

    def begin(self,tick,calls,*,complete):
        rows = super().begin(tick,calls,complete=complete)
        if not self.valid:
            return (Results(),)*len(rows)
        self.pending_votes = {x.query.request:Evidence(x.query,y.base)
                              for x,y in zip(self.pending,rows,strict=True)}
        return tuple(self.support.apply(x.query.before,y.base,y.chosen)
                     for x,y in zip(self.pending,rows,strict=True))

    def finish(self,links):
        if not super().finish(links):
            return False
        self.support.commit(self.pending_votes,links)
        self.pending_votes.clear()
        return True
