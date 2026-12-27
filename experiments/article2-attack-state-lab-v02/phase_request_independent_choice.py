"""Passive request for an independent owner observation on a bounded pair.

The provider must associate a unique local request with one of two immutable
histories. Neither a phase label nor an asserted owner from the disputed
source is an independent confirmation. No records are sent by this module.
"""
from typing import NamedTuple

ALL = 63


class Confirmation(NamedTuple):
    request: object
    lane: int
    received: int


def needed(left, right):
    """Would learning a branch possibly restore a singleton?"""
    return (type(left) is int and type(right) is int and 0<left<=ALL and 0<right<=ALL
            and left!=right and (left.bit_count()==1 or right.bit_count()==1))


class Decision:
    """One local consumer, one issue, one use. The provider is external."""
    def __init__(self, left, right, start, deadline):
        valid = (type(left) is int and type(right) is int and 0<left<=ALL and 0<right<=ALL
                 and type(start) is int and type(deadline) is int and 0<=start<deadline)
        self._options = (left,right) if valid else (ALL,ALL)
        self._start,self._deadline = (start,deadline) if valid else (0,0)
        self.request = object() if needed(*self._options) else None
        self._used = False

    def take(self, now, messages=()):
        """Unavailability keeps both options. Reuse/expiry keeps every phase."""
        if self._used:
            return ALL
        self._used = True
        if type(now) is not int or not self._start<=now<self._deadline:
            return ALL
        union = self._options[0] | self._options[1]
        if self.request is None or type(messages) is not tuple or len(messages)!=1:
            return union
        c, = messages
        if (type(c) is not Confirmation or c.request is not self.request
                or type(c.lane) is not int or c.lane not in (0,1)
                or type(c.received) is not int or not self._start<=c.received<now):
            return union
        return self._options[c.lane]
