"""Online warning at the end of one account-second, before the next case.

Only per-tenant, pseudonymous, previously seen alert data are passed to
the state machine. Labels, incident membership and future times are
strictly part of training/scoring, never part of a query.
"""
from bisect import bisect_left, bisect_right
from collections import defaultdict, deque

HOUR = 3600
DAY = 86400
WINDOWS = (1,60,HOUR,DAY,None)


def level(n):
    return min(n.bit_length(), 5)


class Frontier:
    """Pass all known-user alerts of the same second together. One tenant."""
    def __init__(self):
        self.last = None
        self.by_user = {}
        self.recent = defaultdict(deque)

    def publish(self, stamp, incoming):
        if type(stamp) is not int or (self.last is not None and stamp<=self.last):
            raise ValueError('seconds must increase')
        groups = defaultdict(list)
        for user,category,detector in incoming:
            if (type(user) is not int or user < 0 or
                not all(type(v) is str and v for v in (category,detector))):
                raise ValueError('ambiguous alert')
            groups[user].append((category,detector))
        self.last = stamp
        result = {}
        for user,batch in groups.items():
            previous = self.by_user.get(user)
            q = self.recent[user]
            while q and q[0] < stamp-HOUR:
                q.popleft()
            kinds = tuple(sorted(set(batch)))
            codes = frozenset(d for _,d in kinds)
            if previous is None:
                gap,overlap = 0,0
            else:
                t,prior = previous
                age = stamp-t
                gap = 1+(age>60)+(age>HOUR)+(age>DAY)
                overlap = 1 if prior==codes else (2 if codes & prior else 3)
            # Histories do not contain user keys or raw timestamps.
            volume = (gap,level(len(q)),level(len(batch)))
            result[user] = (volume,tuple(sorted({c for c,_ in kinds})),kinds,overlap)
            self.by_user[user] = stamp,codes
            q.append(stamp)
        return result


def target(stamp, future_tp, horizon=HOUR):
    """For training and scoring only. The current second is excluded."""
    i = bisect_right(future_tp,stamp)
    return int(i<len(future_tp) and future_tp[i]-stamp <= horizon)


def prior_index(times, first, horizon=HOUR):
    """Most recent warning opportunity strictly before the first alert."""
    i = bisect_left(times,first)-1
    if i<0 or (horizon is not None and first-times[i]>horizon):
        return None
    return i
