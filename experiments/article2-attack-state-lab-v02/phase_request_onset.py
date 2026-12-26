"""Passive integrated phase observer. No labels, actuation or timing authority."""
from typing import NamedTuple
from phase_request_task_estimator import TaskEstimator, ALL
from phase_request_prior_prefix import Observer
from phase_request_object_choice import Choice


class Result(NamedTuple):
    previous: int = ALL
    candidate: int = ALL


class TaskObserver:
    """One serialized owner per authenticated task version and session."""

    def __init__(self,scope,table,prefixes,*args,uncertainty=0):
        self._base = TaskEstimator(scope,table,*args,uncertainty=uncertainty)
        self._extra = Observer(prefixes)
        self._fixed = None
        self._pending_count = 1
        self._invalid = False

    @property
    def valid(self):
        return not self._invalid and self._base.valid and self._extra.valid

    def begin(self,tick,fields,*,complete):
        self._pending_count = len(fields) if type(fields) is tuple and fields else 1
        self._extra.begin(tick,fields,complete=complete)
        choices = self._base.begin(tick,fields,complete=complete)
        self._fixed = tuple(c.question is None or c.yes==c.no for c in choices)
        if not self.valid or len(choices)!=self._pending_count:
            self._invalid = True
            return (Choice(),)*self._pending_count
        return choices

    def issue(self,cutoff,replies,*,trusted=False):
        fixed,self._fixed = self._fixed,None
        size,self._pending_count = self._pending_count,1
        raw = self._base.issue(cutoff,replies,trusted=trusted)
        if fixed is None or not self.valid or len(raw)!=size:
            self._invalid = True
            return (Result(),)*size
        prior = tuple(v.candidate for v in raw)
        estimates = self._extra.issue(prior,fixed=fixed)
        if not self.valid:
            return (Result(),)*size
        return tuple(Result(a,b) for a,b in zip(prior,estimates,strict=True))

    def close(self,links,at,status,*,verified):
        if (not self.valid or not self._base.close(links,at,status,verified=verified)
                or not self._extra.close(links,status,verified=verified)):
            self._invalid = True
            self._fixed = None
            return False
        return True
