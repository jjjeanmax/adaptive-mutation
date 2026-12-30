"""Passive diagnostic. Prior, completely observed sequences on this lane only."""
import math
from typing import NamedTuple

from phase_request_frontier372 import Frontier


class Trials(NamedTuple):
    direct: bool
    prior_open: bool
    sample: bool
    depth: bool
    lower: bool
    middle: bool
    upper: bool


class Window:
    """Track past intervals. Never use a future O to change a past output."""

    def __init__(self, *, deform=False):
        self._tracker=Frontier()
        self._through=None
        self._range=None
        self._length=None
        self._closures=0
        self._ever=False
        self._deform=deform
        self._clear()

    def _clear(self):
        self._first=None
        self._last=None
        self._ages=[]
        self._pending=False

    def _learn(self):
        left,right=self._ages[-2:]
        if self._range is None or max(left,self._range[0])>=min(right,self._range[1]):
            self._range=left,right
        else:
            self._range=max(left,self._range[0]),min(right,self._range[1])
        self._length=len(self._ages)
        self._closures+=1

    def reply(self,t,op,status):
        if type(t) not in (int,float) or not math.isfinite(t) or t<0 or (
                self._through is not None and t<=self._through):
            raise ValueError("noncausal time")
        candidate=self._tracker.reply(op,status)
        self._through=t
        if op is None or status is None or status in (0,409):
            self._clear()
            return None
        if op=="O":
            if self._pending and len(self._ages)>=2:
                self._learn()
            self._ever=True
            self._clear()
            return None
        self._pending=False
        if op in ("D","C","X"):
            self._last=t
            return None
        if op!="G" or status!=200:
            self._clear()
            return None
        if not candidate:
            self._clear()
            self._first=t
            return None
        if self._last is None or self._first is None or self._last<=self._first:
            raise ValueError("invalid candidate")
        scale=(2 if self._closures%2 else 0.5) if self._deform else 1
        age=(self._last-self._first)*scale
        self._ages.append(age)
        self._pending=True
        if self._range is None:
            return Trials(True,self._ever,False,False,False,False,False)
        lo,hi=self._range
        return Trials(True,self._ever,True,len(self._ages)>=self._length,
                      age>lo,age>=(lo+hi)/2,age>=hi)
