"""Passive correction at dispatch. A customer response is never a label."""
from collections import deque
from typing import NamedTuple
from phase_lane_links import MS, check


class Context(NamedTuple):
    depth: int
    unpaired: bool
    denials: int

    def revise(self, old, updated, method, *, required=2, cautious=False):
        check(all(type(k) is int and 0 <= k <= 6 for k in (old, updated)))
        check(type(method) is int and method in (0,1))
        check(type(required) is int and required in (0,1,2))
        value = old
        if (method==0 and old in (0,6) and updated==1 and self.unpaired
                and self.denials>=required):
            value = 1
        if value==1 and cautious and self.depth<2:
            return 6
        return value


class PriorResponses:
    """One serialized line, generation-scoped on a trusted local binding."""
    def __init__(self):
        self.items = deque()
        self.valid = True
        self.now = -1
        self.last = -1
        self.open = False

    def _time(self,t):
        check(self.valid)
        self.valid = False
        check(type(t) is int and t>=max(0,self.now))
        self.now = t
        while self.items and self.items[0][0]<t-2000*MS:
            self.items.popleft()

    def returned(self,t,start,status):
        self._time(t)
        check(type(start) is int and self.last<=start<t and start>=0)
        check(type(status) is int and (status==0 or 100<=status<=599))
        recorded = start==self.last
        check(not recorded or self.open)
        self.open = False
        if recorded and self.items:
            check(self.items[-1]==(start,None,True))
            self.items.pop()
        if start>=t-2000*MS:
            self.items.append((start,status,recorded))
        self.last = t
        self.valid = True

    def before(self,t,*,retain=True):
        self._time(t)
        check(type(retain) is bool and t>self.last)
        extra = bool(self.items and self.items[-1][1:]==(200,False))
        denial = sum(s in (401,403) for _,s,_ in self.items) if extra else 0
        result = Context(len(self.items),extra,denial)
        if retain:
            self.items.append((t,None,True))
            self.last = t
            self.open = True
        self.valid = True
        return result
