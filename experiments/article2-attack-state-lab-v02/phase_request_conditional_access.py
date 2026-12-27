"""Passive per-line conditional phase estimates without modifying the tracker.

Choices are hypotheses, never decisions to intervene. Only the local counter
uses a selected mask. The caller must attest the request-to-handle mapping
at use, the fixed lineage for each output position, and event completeness.
"""
from typing import NamedTuple

from phase_request_consumer232c import LocalConsumer, Report
from phase_request_handler_history import signature, ALL
from phase_request_prior_access import PriorAccess
from phase_task_completion import _valid


class Branches(NamedTuple):
    ordinary: int
    left: int   # 0 denotes an unavailable branch, never an externally returned mask
    right: int

    def choose(self,lane=None):
        if not all(type(v) is int and 0<=v<=ALL for v in self) or not self.ordinary:
            return ALL
        if lane is None:
            return (self.left | self.right) or ALL
        if type(lane) is not int or lane not in (0,1):
            return ALL
        return self[lane+1] or ALL


def branches(model,paths,kind,ordinary):
    votes = []
    for lane in (0,1):
        options = {(p[lane],None) for p in paths if p[lane] is not None}
        votes.append(model.decisions(options,kind)[1] if options else 0)
    return Branches(ordinary,*votes)


class ConditionalAccess(PriorAccess):
    """Use one instance per pair of task versions and ordered input stream."""
    def prepare(self,at,method,service,kind):
        ordinary,_ = super().begin(at,method,service,kind)
        if self.tracker.open is None:
            return Branches(ALL,0,0)
        pairs = {}
        for state,lane,past in self.tracker.open[2]:
            pairs.setdefault(state,[None,None])[lane] = signature(past,method,service,kind)
        return branches(self.models[0],{tuple(p) for p in pairs.values()},kind,ordinary)


class AtUse(LocalConsumer):
    """One bounded session, one counter consumer. Never reuse a task version.

    The scheduler registers a unique task and its handle. The trusted ingress
    issues one ticket for a single request. A mismatch consumes that ticket.
    A substituted handle *and* matching substituted assignment cannot be
    detected by this local projection. Never reuse the returned trace.
    """
    def __init__(self, tasks):
        if (type(tasks) is not tuple or len(tasks)!=2 or not all(_valid(t) for t in tasks)
                or tasks[0]==tasks[1] or tasks[0].session!=tasks[1].session
                or tasks[0].clock!=tasks[1].clock):
            raise ValueError('fixed task versions required')
        super().__init__()
        self.tasks = tasks
        self._pending = {}

    def issue(self,values):
        if type(values) is not Branches or len(self._pending)>=256:
            raise ValueError('invalid branches or capacity')
        ticket = object()
        self._pending[ticket] = values
        return ticket

    def consume(self,ticket,receipt,target,handle):
        # Distinguish a missing association from an assertion of liveness.
        values = self._pending.pop(ticket,None) if type(ticket) is object else None
        if (not values or receipt is not ticket or not _valid(target)
                or target not in self.tasks):
            report = None
        else:
            report = Report(target,'unknown',values.choose(self.tasks.index(target)))
        before,after,masks,status,_ = super().apply(target,report,handle,None)
        return before,after,masks[2],status
