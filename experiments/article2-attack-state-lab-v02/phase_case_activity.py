"""Passive context for case-level risk, on one ordered, complete stream.

The adapter groups all first observations at each time. It keeps case keys,
review receipt times and labels outside the prediction input. This module
neither infers task phases nor authorizes use of an estimate.
"""
from collections import Counter, defaultdict, deque
from math import exp, fsum, sqrt
from typing import NamedTuple


class Signal(NamedTuple):
    org: int
    signature: tuple
    objects: tuple


def _drop(table, key):
    if table[key] <= 1:
        del table[key]
    else:
        table[key] -= 1


class Window:
    def __init__(self, length):
        self.length = length
        self.queue = deque()
        self.org = Counter()
        self.signal = Counter()
        self.seen = Counter()
        self.linked = Counter()
        self.distinct = Counter()

    def advance(self, now):
        while self.queue and self.queue[0][0] < now-self.length:
            _, (org, sig, objects) = self.queue.popleft()
            _drop(self.org, org)
            _drop(self.signal, (org, sig))
            for obj in objects:
                _drop(self.seen, (org, obj))
                key = org, sig, obj
                if self.linked[key] == 1:
                    _drop(self.distinct, (org, sig))
                _drop(self.linked, key)

    def push(self, at, event):
        org, sig, objects = event
        self.queue.append((at,event))
        self.org[org] += 1
        self.signal[org,sig] += 1
        for obj in objects:
            self.seen[org,obj] += 1
            if (org,sig,obj) not in self.linked:
                self.distinct[org,sig] += 1
            self.linked[org,sig,obj] += 1

    def snapshot(self, event):
        org,sig,objects = event
        return (self.org[org], self.signal[org,sig], self.distinct[org,sig],
                max((self.seen[org,x] for x in objects), default=0),
                max((self.linked[org,sig,x] for x in objects), default=0))


class Context:
    def __init__(self, hour=3_600_000_000):
        if type(hour) is not int or hour < 1:
            raise ValueError('bad clock')
        self._windows = (Window(hour),Window(hour*24))
        self._last = -1

    def batch(self, at, events):
        if (type(at) is not int or at<=self._last or type(events) is not tuple or not events):
            raise ValueError('one nonempty group per tick')
        for e in events:
            if (type(e) is not Signal or type(e.org) is not int or e.org<0 or
                    type(e.signature) is not tuple or not e.signature or
                    type(e.objects) is not tuple or len(set(e.objects))!=len(e.objects)):
                raise ValueError('invalid observation')
            hash(e.signature)
        for w in self._windows:
            w.advance(at)
        rows = [tuple(w.snapshot(e) for w in self._windows) for e in events]
        for w in self._windows:
            for e in events:
                w.push(at,e)
        self._last = at
        return rows


def encode(event, snapshots):
    """Baseline, full context, and complete loss of the object channel."""
    org,sig,objects = event
    atoms = sorted({(3,i,v) for row in sig for i,v in enumerate(row)})
    base = ((0,), (1,org), (2,sig), (4,org,sig), *atoms)

    def context(missing):
        bins = [int(missing or not objects)]
        for row in snapshots:
            counts = (*row[:2],0,0,0) if missing else row
            bins.extend(x.bit_length() for x in counts)
        return (*base, *((5,j,x) for j,x in enumerate(bins)),
                *((6,sig,j,x) for j,x in enumerate(bins)))
    return base,context(False),context(True)


class DelayedLogit:
    """FTRL-Proximal with alpha=.1, beta=1, L2=1 and no L1.

    A batch of simultaneous reviews makes one update on the sum loss.
    Features belong to the time of observation, not the time of grading.
    """
    def __init__(self):
        self._z = {}
        self._n = {}
        self._w = {}
        self._last = -1
        self._query = -1

    def _value(self, features):
        a = fsum(self._w.get(x,0.) for x in features)
        if a >= 0:
            return 1/(1+exp(-a))
        b = exp(a)
        return b/(1+b)

    def predict(self, at, features):
        if type(at) is not int or at<=self._last or at<self._query or not features:
            raise ValueError('review in future or invalid query')
        self._query = at
        return self._value(features)

    def update(self, at, reviews):
        if type(at) is not int or at<=self._last or at<self._query or not reviews:
            raise ValueError('review time must increase')
        gradients = defaultdict(list)
        for first_at,features,positive in reviews:
            if (type(first_at) is not int or not 0<=first_at<at or
                    type(positive) is not bool or not features):
                raise ValueError('invalid review')
            diff = self._value(features)-positive
            for key in features:
                gradients[key].append(diff)
        for k,values in gradients.items():
            g = fsum(values)
            n = self._n.get(k,0.)
            next_n = n+g*g
            sigma = (sqrt(next_n)-sqrt(n))*10.
            z = self._z.get(k,0.)+g-sigma*self._w.get(k,0.)
            self._n[k] = next_n
            self._z[k] = z
            self._w[k] = -z/(11.+10.*sqrt(next_n))
        self._last = at
