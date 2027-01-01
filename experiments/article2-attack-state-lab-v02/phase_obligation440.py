"""Passive composition with evidence of a prior obligation.

A mere outstanding subscription need not identify a routine job. All
outputs including the hard comparison are for evaluation only.
"""
from phase_prepared440 import ALL, Branches


class History:
    def __init__(self, branches):
        if type(branches) is not Branches:
            raise ValueError('missing frozen table')
        self.streams = branches.stream(),branches.stream()

    def issue(self, i, op, earlier, outstanding):
        if type(earlier) is not bool or type(outstanding) is not bool:
            raise ValueError('observation must be explicit')
        continuing = earlier and outstanding
        masks = []
        for state in self.streams:
            a = state.issue(i,op)
            masks.extend((a, 1 if continuing else a, (a|1) if continuing else a))
        return tuple(masks)

    def returned(self,i,code,hide):
        if type(hide) is not bool:
            raise ValueError('missing visibility')
        for k,state in enumerate(self.streams):
            state.finish(i,None if hide and k else code)


def delivered(masks, receipt):
    if (type(receipt) is not bool or type(masks) is not tuple or len(masks)!=6
            or not all(type(v) is int and 0<v<=ALL for v in masks)):
        raise ValueError('invalid report')
    return masks if receipt else (ALL,)*6
