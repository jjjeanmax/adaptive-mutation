"""Passive onset evidence in a versioned, sequential workflow.

A timing bound applies only to the independently enrolled version. Pauses
outside transport are visible. A complete call sequence is essential. The
window identifies a mechanism conditionally, never the identity or motive.
One instance per task. No input from a future call or from a task label.
"""
from typing import NamedTuple

ACCESS = 4
AMBIGUOUS = 5


class Limit(NamedTuple):
    epoch: object
    max_ns: int


def _time(t):
    return type(t) is int and t>=0


def _valid(limit, epoch):
    return (type(limit) is Limit and type(epoch) is object and limit.epoch is epoch
            and _time(limit.max_ns) and limit.max_ns>0)


def eligible(lower, limit, epoch):
    return (_time(lower) and _valid(limit,epoch) and lower>=limit.max_ns+1000)


class AttemptWindow:
    """Observe groups of completed operations between cooperative waits.

    A read with a changed configuration also triggers a registry operation
    before waiting. A lost code in a lone read therefore cannot hide that
    change. Reset the lower bound on every possible change.
    """
    def __init__(self, epoch):
        if type(epoch) is not object:
            raise ValueError('opaque version required')
        self.epoch=epoch
        self.last=-1
        self.paused=False
        self.wake=self.first=None
        self.seen=0
        self.group=[]
        self.live=True
        self.initialized=False
        self.done=False

    def revoke(self):
        self.live=False
        self.group.clear()
        self.first=None

    def _clock(self,t):
        if not _time(t) or t<=self.last:
            self.revoke()
            raise ValueError('invalid clock order')
        self.last=t

    def completed(self,rank,op,status,sent,back):
        if not self.live:
            return
        if (self.paused or type(rank) is not int or rank!=self.seen or type(op) is not str
                or (status is not None and
                    (type(status) is not int or not (status==0 or 100<=status<=599)))):
            self.revoke()
            return
        self._clock(sent)
        self._clock(back)
        self.seen+=1
        if not self.initialized:
            if op!='G' or status not in (200,None):
                self.revoke()
            else:
                self.initialized=True
            return
        if not self.group:
            if op not in ('D','C','X'):
                self.revoke()
                return
            if self.first is None:
                self.first=sent
        elif len(self.group)!=1 or op!='G':
            self.revoke()
            return
        self.group.append(status)

    def pause(self,t,limit,epoch):
        if not self.live:
            return None
        self._clock(t)
        if self.paused or self.epoch is not epoch or not _valid(limit,epoch):
            self.revoke()
            return None
        self.paused=True
        if not self.initialized:
            return None
        if not self.group:
            self.revoke()
            return None
        code=self.group[0]
        repeated=len(self.group)==2
        self.group.clear()
        if code==409 or (repeated and code is None):
            self.first=None
            if not repeated:
                self.revoke()
        elif repeated and code!=0 and self.wake is not None and not self.done:
            if eligible(self.wake-self.first,limit,epoch):
                self.done=True
                return ACCESS
        return None

    def resume(self,t):
        if not self.live:
            return
        self._clock(t)
        if not self.paused:
            self.revoke()
            return
        self.paused=False
        self.wake=t


class Once:
    """Freeze the first access hint. Do not mask a subsequent different phase."""
    def __init__(self):
        self.emitted=False

    def merge(self,previous,supplement):
        if previous not in (None,4,8,16,32) or supplement not in (None,4):
            raise ValueError('unexpected phase')
        mask=previous or supplement
        if mask!=ACCESS:
            return mask
        if self.emitted:
            return None
        self.emitted=True
        return mask
