"""Passive per-task observer. The caller authenticates each input and closure.

Use a separate instance per current (session, task, version). No label or
earlier published prediction enters begin, issue, or close. Neither output
is authority to act. The candidate assumes reliable service status records.
"""
from collections import Counter
from types import MappingProxyType
from typing import NamedTuple
from phase_request_history import ALL
from phase_request_isolated import Isolated
from phase_request_restored import Hint, identity
from phase_request_service_agreement import Observer


class Estimate(NamedTuple):
    original: int = ALL
    preference: int = ALL
    candidate: int = ALL


class TaskEstimator:
    """One serialized owner. Never feed an unverified status as a known code."""

    def __init__(self, scope, table, *models, uncertainty=0):
        self._base = Isolated(scope,*models,uncertainty=uncertainty)
        if any(type(row) is not tuple or len(row)!=4 or type(row[0]) is not int
               or row[0] not in (1,2,4,8,16,32) for row in table.values()):
            raise ValueError('bad phase table')
        self._projection = Observer(MappingProxyType(dict(table)))
        self._open = None
        self._retired = False

    @property
    def valid(self):
        return not self._retired and self._base.valid and self._projection.history.valid

    def begin(self,tick,fields,*,complete):
        self._open = None
        choices = self._base.begin(tick,fields,complete=complete)
        if self.valid:
            self._open = tick,fields,choices
        return choices if self.valid else tuple(type(c)() for c in choices)

    def issue(self,cutoff,replies,*,trusted=False):
        opened,self._open = self._open,None
        raw = self._base.issue(cutoff,replies,trusted=trusted)
        if not self.valid or opened is None:
            self._retired = True
            return (Estimate(),)*len(raw)
        tick,fields,choices = opened
        owners = Counter(identity(f)[1] for f in fields)
        baseline = []
        for field,choice,mask in zip(fields,choices,raw,strict=True):
            if choice.question is None:
                baseline.append((mask,mask,mask))
            elif (type(field) is Hint and field.method=='POST' and owners[field.before]==1
                  and choice.yes!=choice.no and 16 in (choice.yes,choice.no)):
                baseline.append((16,16,16))
            else:
                baseline.append((mask,choice.yes,choice.no))
        result = self._projection.issue(tick,fields,tuple(baseline),complete=True)
        if not self.valid:
            return (Estimate(),)*len(raw)
        return tuple(Estimate(value,p.previous,p.conditional)
                     for value,p in zip(raw,result,strict=True))

    def close(self,links,at,status,*,verified):
        # A missing code is not a failed link. Pass {} if all codes are missing.
        if (verified is not True or not self.valid or self._open is not None
                or not self._base.close(links,at)
                or not self._projection.close(links,status,verified=verified)):
            self._retired = True
            self._open = None
            return False
        return True
