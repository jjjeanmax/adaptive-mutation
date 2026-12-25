"""Passive two-source gate for closed completion totals.

The two arguments must come from separately authenticated collectors. Each
sends ONE final message for the complete service/window. This gate tolerates
one bad summary provided the other, the register and the known bits are
correct. It does not infer origin, purpose, independence or network delay.
Call before the first registration of each tick. No retroactive revisions.
"""
from collections import Counter

from phase_request_history import key
from phase_request_total import Total, valid_window


class PairTotals:
    def __init__(self, width, max_age=250_000_000):
        if not (type(width) is type(max_age) is int and min(width, max_age) > 0):
            raise ValueError('positive integer durations required')
        self.width = width
        self.max_age = max_age
        self.last = -1
        self.pending = {}
        self.closed = set()
        self.stats = Counter()

    def _index(self, item, tick):
        if type(item) is not Total or not valid_window(item.window):
            return None
        w = item.window
        if w.start % self.width or w.stop - w.start != self.width:
            return None
        if not (type(item.received) is int and w.stop <= item.received < tick
                and self.last <= item.received and tick - w.stop < self.max_age):
            return None
        return w

    def advance(self, tick, service, consumer):
        """Emit matching totals once. CompletedGroups checks the primary register."""
        if (type(tick) is not int or tick <= self.last or
                type(service) is not tuple or type(consumer) is not tuple):
            raise ValueError('strictly increasing complete groups required')
        for w in tuple(self.pending):
            if tick - w.stop >= self.max_age:
                del self.pending[w]
                self.stats['expired'] += 1
        self.closed = {w for w in self.closed if tick - w.stop < self.max_age}
        for side, reports in enumerate((service, consumer)):
            for item in reports:
                w = self._index(item, tick)
                if w is None or w in self.closed:
                    self.stats['unavailable'] += 1
                    continue
                pair = self.pending.setdefault(w, {})
                if (side in pair or type(item.keys) is not tuple or not item.keys
                        or not all(key(k) for k in item.keys)
                        or len(frozenset(item.keys)) != len(item.keys)
                        or type(item.successes) is not int
                        or not 0 <= item.successes <= len(item.keys)):
                    self.stats['invalid'] += 1
                    self.closed.add(w)
                    self.pending.pop(w)
                    continue
                pair[side] = item
        agreed = []
        for w, pair in tuple(self.pending.items()):
            if len(pair) != 2:
                continue
            left, right = pair[0], pair[1]
            del self.pending[w]
            self.closed.add(w)
            if set(left.keys) != set(right.keys):
                self.stats['membership'] += 1
            elif left.successes != right.successes:
                self.stats['conflict'] += 1
            else:
                self.stats['agree'] += 1
                agreed.append(left._replace(received=max(left.received, right.received)))
        self.last = tick
        return tuple(agreed)
