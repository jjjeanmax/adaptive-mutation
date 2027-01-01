"""Passive evidence of a source read versus service from a local copy.

A cache hit is not a phase label. An observation can authorize neither
operation. The final snapshot has to be the one used for dispatch.
"""
from typing import NamedTuple
from phase_early_assignment437 import valid, ALL

SOURCE = 1
COPY = 2
EITHER = SOURCE | COPY


class Generation(NamedTuple):
    epoch: int
    version: int


def path(source,copy):
    for record in (source,copy):
        if record is None:
            return EITHER
        if (type(record) is not Generation
                or type(record.epoch) is not int or record.epoch<=0
                or type(record.version) is not int or record.version<=0):
            return EITHER
    return COPY if source==copy else SOURCE


class Read:
    __slots__ = ('binding','mask','initial')

    def __init__(self,table,history,binding,source,copy):
        if not valid(binding):
            raise ValueError('assignment')
        self.binding = binding
        self.mask = table.get((history,binding.operation),ALL)
        self.initial = path(source,copy)

    def possibilities(self,stable=False):
        if stable is not True:
            return EITHER
        return self.initial

    def close(self,binding,source,copy):
        issued = self.binding
        self.binding = None
        if issued is None or not valid(binding) or issued!=binding:
            return EITHER,None
        current = path(source,copy)
        return current,self.mask if current==SOURCE else None
