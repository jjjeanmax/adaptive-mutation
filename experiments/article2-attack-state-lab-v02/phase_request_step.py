"""Passive comparisons for one authenticated task revision.

Output fields are alternative hypotheses, not a basis for enforcement.
The caller supplies observed route classes and authenticates the binding.
No literal path, run identity, phase truth or downstream action is an input.
"""
from typing import NamedTuple

from phase_request_streaming import PhaseStream, Hint, LIMIT, ALL, identity, status


class Route(NamedTuple):
    description: bool
    nested_number: bool


class Options(NamedTuple):
    baseline: int = ALL
    once: int = ALL
    repeated: int = ALL
    nested: int = ALL
    inverted: int = ALL


class Prior(NamedTuple):
    method: str
    service: int
    direct: bool
    repeated: bool
    first_description: bool


def variants(mask, method, service, previous, nested):
    """Previous is present only after a unique, successful verified completion."""
    if type(mask) is not int or not 1<=mask<=ALL:
        return Options()
    once = repeated = typed = inverted = mask
    if type(previous) is Prior:
        if (method==previous.method=='POST' and mask==49
                and previous.service==service):
            if previous.direct is True:
                once = 16
            if previous.repeated is True:
                repeated = 16
        if (method==previous.method=='GET' and mask==3 and previous.first_description is True
                and previous.service!=service):
            if nested is True:
                typed = 2
            if nested is False:
                inverted = 2
    return Options(mask,once,repeated,typed,inverted)


class StepStream(PhaseStream):
    """Same begin, issue and close order as PhaseStream. Never amend a result.

    Only the repeated control can propagate a refined answer. A lost or late
    completion, broken binding or unordered group cannot confirm a previous step.
    """
    def __init__(self,*args,**kwargs):
        super().__init__(*args,**kwargs)
        self._stored = {}
        self._previous = {}
        self._initial = set()
        self._routes = {}

    def _stop(self):
        self._stored.clear()
        self._previous.clear()
        self._initial.clear()
        self._routes.clear()
        return super()._stop()

    def _advance(self,name,tick,observed):
        waiting = self._waiting.get(name)
        if waiting is None:
            self._initial.add(name)
        else:
            at,entries = waiting
            if tick-at>LIMIT:
                self._initial.add(name)
            for field,event in entries:
                rid,_ = identity(field)
                past = self._stored.pop(rid,None)
                code = status(event,self._inbox.get(rid),observed,verified=True)
                if (name not in self._initial and len(entries)==1
                        and code is not None and 200<=code<300 and past is not None):
                    if event.before!=event.after:
                        past = past._replace(first_description=False)
                    self._previous[name] = past
        super()._advance(name,tick,observed)

    def begin(self,tick,observed,fields,*,complete,routes=None):
        self._previous.clear()
        self._initial.clear()
        self._routes.clear()
        choices = super().begin(tick,observed,fields,complete=complete)
        if self.valid and type(routes) is dict:
            # Unknown or unbound routes never supply observation evidence.
            bound = {identity(f)[0] for f in fields if type(f) is not Hint}
            if routes.keys()<=bound:
                self._routes = {rid:r for rid,r in routes.items() if type(r) is Route
                                and type(r.description) is bool and type(r.nested_number) is bool
                                and not (r.description and r.nested_number)}
        return choices

    def issue(self,cutoff,replies,*,trusted):
        base = super().issue(cutoff,replies,trusted=trusted)
        if not self.valid:
            return (Options(),)*len(base)
        _,fields,owners,choices = self._open
        out = []
        for f,b,choice in zip(fields,base,choices,strict=True):
            rid,k = identity(f)
            method = f.method if type(f) is Hint else f.query.method
            single = owners[k]==1
            prev = self._previous.get(k) if single else None
            route = self._routes.get(rid)
            row = variants(b.phases,method,f.service,prev,
                           route.nested_number if route is not None else None)
            out.append(row)
            # When a POST has two choices including 16 the base already
            # selects 16 regardless of the early reply. Other nonfixed
            # choices cannot establish a stable singleton.
            fixed = (choice.question is None or choice.yes==choice.no or
                     (method=='POST' and single and 16 in (choice.yes,choice.no)))
            self._stored[rid] = Prior(method,f.service,single and fixed and row.baseline==16,
                                     single and row.repeated==16,
                                     single and k in self._initial and route is not None
                                     and route.description)
        return tuple(out)
