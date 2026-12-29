"""Passive context for serialized calls, conditional on a workflow hypothesis.

No authorization or response action. An untrusted session invalidates this
object. A fresh generation must start with an empty state.
"""
from phase_lane_links import KEEP, DUE, UNKNOWN, check


class PreviousAction:
    def __init__(self):
        self.last = self.now = self.completed = -1
        self.pending = self.confirmed = None
        self.valid = True

    def _time(self, at, bound):
        check(self.valid)
        self.valid = False
        check(bound is True and type(at) is int and at >= max(0,self.now))
        self.now = at

    def returned(self, at, start, status, *, bound):
        self._time(at,bound)
        check(type(start) is int and 0 <= start < at and start>self.completed)
        self.completed = at
        check(type(status) is int and (status==0 or 100<=status<=599))
        if (start!=self.last or not 200<=status<300 or
                self.confirmed is not None and at-self.confirmed[0]>KEEP):
            self.confirmed = None
        if start==self.last and 200<=status<300 and self.pending is not None:
            self.confirmed = self.pending
        self.pending = None
        self.valid = True

    def enter(self, at, method, code, *, retain, bound):
        self._time(at,bound)
        check(type(method) is int and method in (0,1))
        check(type(code) is int and 0<=code<=UNKNOWN and type(retain) is bool)
        check(at>max(self.last,self.completed))
        if (at-self.last>DUE or retain and (method or code==0) or
                self.confirmed is not None and at-self.confirmed[0]>KEEP):
            self.confirmed = None
        target = 0 if self.confirmed is None or method or code==0 else self.confirmed[1]+1
        if retain:
            self.pending = (at,code) if method and code in (2,4) else None
            self.last = at
        self.valid = True
        eligible = code==UNKNOWN or code in (3,5) and code!=target
        change = target if target and eligible else code
        return code, (change if target==5 else code), change, (change if code==UNKNOWN else code)
