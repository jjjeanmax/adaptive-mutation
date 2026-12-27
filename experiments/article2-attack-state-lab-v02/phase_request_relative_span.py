"""Passive per-task time scale for expanding a previously computed phase set.

Assumptions of DispatchQueue apply. Group updates are simultaneous. Only a
confirmed assignment can extend a series. A mixed or unassigned group
invalidates its time scale. No series state can remove a candidate.
"""
from phase_request_dispatch_tree import DispatchQueue
from phase_request_two_lines import GAP

FIRST = 1_985_111_060


def update(prior,verb,at):
    """State is (verb, first tick, last tick, distinct ticks, previous span)."""
    if prior is None or at-prior[2]>GAP:
        return verb,at,at,1,0
    method,start,last,ticks,previous = prior
    if at<=last:
        raise ValueError('only one update per closed timestamp group')
    if method==verb:
        return verb,start,at,ticks+1,previous
    return verb,at,at,1,last-start if ticks>=4 else 0


def extend(pair,series):
    bit,higher = pair
    if series is None or bit not in (2,4,8,16):
        return pair
    _,start,at,_,scale = series
    age = at-start
    if (10*age>=9*scale if scale else bit==2 and age>=FIRST):
        return (bit|(bit<<1)|1,higher)
    return pair


class PaceQueue(DispatchQueue):
    """The series becomes a prior only if close validates the whole group."""

    def __init__(self,model,jobs,capacity=64):
        super().__init__(model,jobs,capacity)
        self.series = (None,None)
        self.next_series = None

    def issue_at(self,at,group,proof,sample,*,sent,decision):
        original = super().issue_at(at,group,proof,sample,sent=sent,decision=decision)
        if self.reason or self.fast_lanes is None:
            self.next_series = (None,None)
            return original
        if len(group)==1:
            lane = self.fast_lanes[0]
            current = update(self.series[lane],group[0].method,at)
            self.next_series = ((self.series[0],current) if lane else (current,self.series[1]))
            return (extend(original[0],current),)
        seen = [None,None]
        for q,i in zip(group,self.fast_lanes,strict=True):
            if seen[i] is None:
                seen[i] = q.method
            elif seen[i]!=q.method:
                seen[i] = False
        self.next_series = tuple(past if v is None else update(past,v,at) if v else None
                                 for past,v in zip(self.series,seen,strict=True))
        return tuple(extend(pair,self.next_series[i])
                     for pair,i in zip(original,self.fast_lanes,strict=True))

    def close(self,group):
        if not super().close(group):
            self.series = (None,None)
            self.next_series = None
            return False
        self.series,self.next_series = self.next_series,None
        return True
