"""Cross-check only newly narrowed sets. Two views, shared provenance.

Consumes actual query bindings and method/opaque object equality. The
second observer never needs a response code or size. Its agreement is not
evidence of legitimacy. No calls, label data, or response actions.
"""
from typing import NamedTuple
from phase_response_order import ALL, Call
from phase_response_alignment import Sequence
from phase_response_missing import Observer
from phase_request_structure import Predictor, BoundCall, Query, query_ok


class Estimates(NamedTuple):
    reset: int = ALL
    compatible: int = ALL
    screened: int = ALL
    relaxed: int = ALL
    no_objects: int = ALL
    structure: int = ALL


def screen(reset, compatible, support):
    if any(type(x) is not int or not 1<=x<=ALL for x in (reset,compatible)):
        return ALL
    if type(support) is int and support==compatible and support.bit_count()==1:
        return compatible
    return reset | compatible


class Checked:
    """One trusted serial stream. An object gap permanently disables that view."""
    def __init__(self, sizes, structure):
        self.model = sizes
        self.monitor = Observer(sizes)
        self.other = Predictor(structure)
        self.contiguous = {}
        self.queries = None

    def begin(self, tick, calls, *, profile, complete, objects_complete):
        valid = (type(calls) is tuple and 0<len(calls)<=4096 and
                 all(type(q) is Query and query_ok(q) for q in calls))
        converted = tuple(Call(q.request,q.before,q.method) for q in calls) if valid else ()
        responses = self.monitor.begin(tick,converted,profile=profile,complete=complete)
        if not valid or not self.monitor.transport.valid:
            self.queries = None
            self.contiguous.clear()
            self.other.valid = False
            return (Estimates(),)*(len(calls) if type(calls) is tuple else 1)
        if objects_complete is not True:
            self.other.valid = False
        self.queries = calls
        out = []
        for q,result in zip(calls,responses,strict=True):
            view = self.other.view(tick,q)
            verbs = self.contiguous.get(q.before,Sequence()).inputs(q.method)[0]
            reset = self.model.query((verbs,(),()),profile=profile,complete=True)[0].phases
            s = result.phases
            verified = view.mask if view.level>=4 else ALL
            out.append(Estimates(reset,s,screen(reset,s,verified),
                                 screen(reset,s,view.mask),reset|s,view.mask))
        return tuple(out)

    def finish(self, completed):
        calls,self.queries = self.queries,None
        if not self.monitor.finish(completed):
            self.contiguous.clear()
            self.other.valid = False
            return False
        check_rows = tuple(zip(calls,completed,strict=True))
        if self.other.valid:
            self.other.commit(self.monitor.transport.last,tuple(BoundCall(q,e.after)
                                                             for q,e in check_rows))
        for q,e in check_rows:
            prev = self.contiguous.pop(q.before,Sequence())
            self.contiguous[e.after] = prev.append(q.method,e.size)
        return True
