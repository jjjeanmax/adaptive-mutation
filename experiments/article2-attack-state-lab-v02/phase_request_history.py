"""Passive request-level phase hypotheses from prior server observations.

No caller identity or clock is a classification feature. A pseudonymous
service lineage is not a task, authorization proof or a ground truth label.
One observer per trusted namespace and observation period. Never actuates.
"""
from collections import deque
from typing import NamedTuple

ALL = 63
MIN_SUPPORT = 10
HISTORY = 48
VIEWS = ('aggregate', 'session', 'lineage')
LIMIT = 250_000_000


class Query(NamedTuple):
    request: str
    before: str
    resource: int
    method: str


class Completion(NamedTuple):
    query: Query
    after: str
    status: int
    observed: bool = True


class Estimate(NamedTuple):
    phases: int = ALL
    forced: int = ALL
    counts: tuple = ()


def key(value):
    return type(value) is str and 0 < len(value) <= 128 and bool(value.strip())


def query_ok(q):
    return (type(q) is Query and key(q.request) and key(q.before)
            and type(q.resource) is int and q.resource >= 0
            and type(q.method) is str and q.method in ('GET','POST'))


def features(history, query):
    """Describe request before the current outcome. History is already bounded."""
    verb = int(query.method == 'POST')
    seq = tuple(row[0] for row in history)
    # 0/1 = GET success/other. 2/3 = POST success/other.
    writes = tuple(k for k in seq if k >= 2)[-3:]
    reads = sum(k == 1 for k in seq[-12:])
    repeat = any(k == query.resource for _,k in history)
    run = 0
    for v in reversed(seq):
        if (v >= 2) != bool(verb):
            break
        run += 1
    base = (verb, min(run, 4), min(reads, 2))
    return ((verb,), (verb,seq[-2:]), base, base+(writes,),
            base+(writes, repeat), (verb,seq[-4:],writes,repeat,min(reads,2)))


def decide(counts, cutoff):
    if (type(counts) is not tuple or len(counts) != 6 or
            any(type(n) is not int or n < 0 for n in counts) or
            type(cutoff) is not int or not 0 <= cutoff <= 1_000_001 or
            sum(counts) < MIN_SUPPORT):
        return Estimate()
    peak = max(counts)
    forced = 1 << counts.index(peak) if counts.count(peak) == 1 else ALL
    mask = forced if 1_000_000*peak >= cutoff*sum(counts) else ALL
    return Estimate(mask, forced, counts)


class Histories:
    """Commit a complete group only after all queries at its clock tick.

    An edge between two keys must be provided by the trusted server, never
    by a client. A detected gap, a reused key or a malformed binding retires
    the current observation period. No reconstruction from future rows.
    """
    def __init__(self, view):
        if view not in VIEWS:
            raise ValueError('unknown scope')
        self.view = view
        self.last = -1
        self.log = {}
        self.closed = set()
        self.known = set()
        self.requests = set()
        self.valid = True

    def _index(self, session):
        return '*' if self.view == 'aggregate' else session

    def snapshot(self, tick, q):
        if not (self.valid and type(tick) is int and tick > self.last and query_ok(q)
                and q.before not in self.closed and q.request not in self.requests):
            return None
        return features(self.log.get(self._index(q.before), ()), q)

    def commit(self, tick, group, *, complete):
        if not (self.valid and complete is True and type(tick) is int and
                self.last < tick and type(group) is tuple and 0 < len(group) <= 4096):
            self.valid = False
            return
        self.last = tick
        for item in group:
            if not (type(item) is Completion and query_ok(item.query) and key(item.after)
                    and type(item.observed) is bool
                    and type(item.status) is int and 100 <= item.status <= 599):
                self.valid = False
                return
            q = item.query
            new = item.after
            if (q.request in self.requests or q.before in self.closed or
                    new in self.closed or (new != q.before and new in self.known)):
                self.valid = False
                return
            self.requests.add(q.request)
            self.known.update((q.before, new))
            index = self._index(q.before)
            bucket = self.log.setdefault(index, deque(maxlen=HISTORY))
            symbol = 2*int(q.method == 'POST') + int(not 200 <= item.status < 300)
            if item.observed:
                bucket.append((symbol, q.resource))
            if new != q.before:
                self.closed.add(q.before)
                if self.view != 'aggregate':
                    self.log.pop(q.before)
                    self.log[new] = bucket if self.view == 'lineage' else deque(maxlen=HISTORY)


def predict(table, cutoff, vector):
    if vector is not None:
        for i in reversed(range(len(vector))):
            counts = table[i].get(vector[i])
            if counts is not None and sum(counts) >= MIN_SUPPORT:
                return decide(counts, cutoff)
    return Estimate()


def applicable(result, request, current, cut, ready, now, *, live):
    """Caller confirms a still-running invocation under the same query key."""
    if not (live is True and query_ok(request) and query_ok(current) and request == current
            and type(result) is Estimate and type(result.phases) is int
            and 0 < result.phases <= ALL
            and all(type(t) is int for t in (cut, ready, now))
            and 0 <= cut <= ready <= now < cut+LIMIT):
        return ALL
    return result.phases
