"""Event-driven estimates at a passive HTTP observer.

Line pattern does not establish intent or prove attribution. Phase applies
to the whole stream. The two distributions do not condition on one another.
"""
from collections import Counter, deque
from typing import NamedTuple

MS = 1_000_000
HEADS = ('line', 'phase')
CONTROLS = ('action', 'order', 'context')
MIN_SUPPORT = 10
WINDOW = 600 * MS


class Reading(NamedTuple):
    at: int
    service: int
    resource: int
    method: str
    status: int


def check(ok):
    if not ok:
        raise ValueError('invalid observation or conditional counts')


def symbol(r):
    return int(r.method == 'POST') * 3 + (0 if 200 <= r.status < 300 else
                                         1 if r.status in (401, 403) else 2)


class Prefix:
    """One bounded sequence per independently identified observation scope."""
    def __init__(self):
        self.rows = deque()
        self.last = -1
        self.valid = True

    def update(self, row, *, complete):
        if not (self.valid and type(complete) is bool and complete and
                type(row) is Reading and type(row.at) is int and row.at > self.last and
                all(type(v) is int and v >= 0 for v in (row.service, row.resource)) and
                type(row.status) is int and 100 <= row.status <= 599 and
                type(row.method) is str and row.method in ('GET', 'POST')):
            self.valid = False
            return None
        self.last = row.at
        h = self.rows
        while h and row.at - h[0].at > WINDOW:
            h.popleft()
        if len(h) >= 512:
            self.valid = False
            return None
        here = symbol(row)
        near = []
        for v in reversed(h):
            if row.at - v.at >= 25*MS or len(near) >= 4:
                break
            near.append((symbol(v), 2 if v.resource == row.resource and v.service == row.service
                         else int(v.service == row.service)))
        order = tuple(k for k, _ in near)
        context = tuple(near)
        last = row.at - h[-1].at if h else WINDOW + 1
        gap = int(last >= 2*MS) + int(last >= 10*MS) + int(last >= 25*MS) + int(last >= 90*MS)
        repeated = any(v.service == row.service and v.resource == row.resource for v in h)
        recent = Counter(map(symbol, h))
        traffic = (min(3, recent[0]//3), min(2, recent[1]+recent[2]),
                   min(3, recent[3]//2), min(2, recent[4]+recent[5]))
        h.append(row)
        return ((here,), (here, order[:1]), (here, order),
                (here, context[:1]), (here, context[:2], repeated),
                (here, context, repeated, gap),
                (here, traffic), (here, traffic, context[:1]),
                (here, traffic, context[:2], repeated))


def ladder(head, mode):
    if mode == 'action':
        return (0,)
    if mode == 'order':
        return (2, 1, 0)
    if mode == 'context':
        return (5, 4, 3, 2, 1, 0) if head == 'line' else (8, 7, 6, 4, 3, 2, 1, 0)
    raise ValueError('unknown mode')


def decide(counts, n, cutoff):
    total = sum(counts)
    if total < MIN_SUPPORT:
        return n, -1
    best = max(counts)
    conf = best * 1000000 // total
    if counts.count(best) > 1 or conf < cutoff:
        return n, conf
    return counts.index(best), conf


class EventEstimator:
    """Frozen empirical tables. Unknown is encoded as the number of classes."""
    def __init__(self, weights):
        self.prefix = Prefix()
        self.table = {}
        for head, n in zip(HEADS, (2, 6)):
            values = {}
            for level, cells in enumerate(weights[head]):
                for key, counts in cells:
                    check(type(key) is tuple and len(counts) == n and
                          all(type(v) is int and v >= 0 for v in counts) and
                          (level, key) not in values)
                    values[level, key] = tuple(counts)
            self.table[head] = values
        self.steps = [(head, n, ladder(head, mode))
                      for mode in CONTROLS for head, n in zip(HEADS, (2, 6))]

    def reset(self):
        self.prefix = Prefix()

    def update(self, row, *, complete, cutoffs):
        check(type(cutoffs) is tuple and len(cutoffs) == len(self.steps) and
              all(type(v) is int and 0 <= v <= 1000001 for v in cutoffs))
        keys = self.prefix.update(row, complete=complete)
        out = []
        for (head, n, levels), cutoff in zip(self.steps, cutoffs):
            chosen = (n, -1)
            if keys is not None:
                for i in levels:
                    freqs = self.table[head].get((i, keys[i]))
                    if freqs is not None and sum(freqs) >= MIN_SUPPORT:
                        chosen = decide(freqs, n, cutoff)
                        break
            out.append(chosen)
        return tuple(out)
