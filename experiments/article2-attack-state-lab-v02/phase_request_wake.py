"""Passive two-lane check for a new burst after inactivity. No enforcement.

Time unit is a nanosecond. One instance for one confirmed pair of channels.
Sequence numbers refer only to completed notifications on a given channel.
"""
from collections import deque
from typing import NamedTuple

MS = 1_000_000
IDLE = 350*MS
BURST = 25*MS
LIFETIME = 100*MS
UNKNOWN = 6
NAMES = ('base', 'suspend', 'wake', 'confirm')


class Return(NamedTuple):
    lane: int
    seq: int
    at: int
    status: int


class Wake:
    def __init__(self):
        self.tail = [deque(maxlen=32), deque(maxlen=32)]
        self.last = -1
        self.candidate = None
        self.valid = True

    def _time(self, t):
        if type(t) is not int or t<0 or t<self.last:
            self.valid = False
        if self.valid:
            self.last = t
        return self.valid

    def _background(self, lane, at):
        # Three consecutive delivered responses on the other channel.
        count = 0
        newer = None
        for other in reversed(self.tail[1-lane]):
            if other.at >= at:
                continue
            if at-other.at > IDLE:
                break
            if newer and (newer.seq!=other.seq+1 or newer.at-other.at>=BURST):
                count = 0
            count += 1
            if count >= 3:
                return True
            newer = other
        return False

    def ingest(self, t, item):
        if not (self._time(t) and type(item) is Return and
                all(type(x) is int for x in item) and item.lane in (0,1) and
                0 <= item.at <= t and item.seq>0 and 100<=item.status<=599):
            self.valid = False
            return
        tail = self.tail[item.lane]
        last = tail[-1] if tail else None
        if last and (item.at<=last.at or item.seq<=last.seq):
            self.valid = False
            return
        complete = item.seq==(last.seq+1 if last else 1)
        if self.candidate and self.candidate[0].lane==item.lane:
            first, _ = self.candidate
            if (complete and item.seq==first.seq+1 and item.at-first.at<BURST
                    and item.status in (200,401)):
                self.candidate = (first,item.status)
            else:
                self.candidate = None
        if (complete and item.status==200 and (not last or item.at-last.at>=IDLE)
                and self._background(item.lane,item.at)):
            self.candidate = (item,None)
        tail.append(item)

    def evaluate(self, t, base):
        if not self._time(t) or type(base) is not int or base not in range(7):
            self.valid = False
            return (UNKNOWN,)*len(NAMES)
        same = (base,)*len(NAMES)
        if not self.candidate:
            return same
        first, second = self.candidate
        age = t-first.at
        if age>=LIFETIME or base in (1,2,3,4,5):
            self.candidate = None
            return same
        strong = second==401 or (second==200 and age>=BURST)
        return base,UNKNOWN,1,1 if strong else UNKNOWN
