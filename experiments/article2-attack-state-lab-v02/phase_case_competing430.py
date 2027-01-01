"""Retrospective triage from two competing histories in one organization.

No incident ids, grades, future events or actions at observation time.
Only a context for estimating the case grade, never an authorization.
"""
from collections import deque
from math import fsum

from phase_case_profile import LABELS, MASS
from phase_case_specificity420 import Specificity
from phase_case_specificity_fit420 import Fit


class Recent:
    """Two distinct keys suffice to find the newest one excluding one key."""

    __slots__ = ('first', 'second')

    def __init__(self):
        self.first = self.second = None

    def add(self, key, time):
        if self.first is not None and self.first[0] != key:
            self.second = self.first
        self.first = (key, time)

    def except_key(self, key):
        recent = self.first
        if recent is not None and recent[0] == key:
            recent = self.second
        return None if recent is None else recent[1]


def age(second, stamp):
    if stamp is None:
        return 4
    if stamp >= second:
        raise ValueError('history must predate the query')
    return sum(second - stamp >= k for k in (300, 3600, 86400))


def context(second, same, other_detector, other_account):
    # Compare exact seconds even inside one bin. Zero also marks two absences.
    a, b = other_detector, other_account
    order = 0 if a == b else 1 if b is None or a is not None and a > b else -1
    low, high = sorted((age(second, a), age(second, b)))
    return (age(second, same), low, high, order)


class History:
    def __init__(self, lag=0, omit_period=0):
        self.freq = Specificity(lag=lag, omit_period=omit_period)
        self._lag, self._omit, self._step = lag, omit_period, 0
        self._pending = deque()
        self._users, self._detectors, self._same = {}, {}, {}

    def before(self, second, rows):
        counts = self.freq.before(second, rows)
        while self._pending and self._pending[0][0] + self._lag < second:
            t, batch = self._pending.popleft()
            for d, u in batch:
                if u is not None:
                    self._users.setdefault(u, Recent()).add(d, t)
                    self._detectors.setdefault(d, Recent()).add(u, t)
                    self._same[d, u] = t
        if not self._omit or self._step % self._omit:
            self._pending.append((second, rows))
        self._step += 1
        result = []
        for (detector, user), c in zip(rows, counts, strict=True):
            info = None
            if c is not None and c[1] > 0:
                same = self._same.get((detector, user))
                a = self._users[user].except_key(detector)
                b = (self._detectors[detector].except_key(user)
                     if detector in self._detectors else None)
                if ((same is not None, a is not None, b is not None) !=
                        (c[3] > 0, c[1] > c[3], c[2] > c[3])):
                    raise ValueError('inconsistent history')
                info = context(second, same, a, b)
            result.append((c, info))
        return tuple(result)


def layers(alert, frame):
    counts, extra = frame
    base = alert.keys()[3]
    if base is None or extra is None:
        return ()
    key = (base, counts[2] > 0, counts[3] > 0)
    return tuple((key, extra[:length]) for length in range(1, 5))


class ContextFit:
    def __init__(self):
        self.reference = Fit()
        self.tables = [{} for _ in range(4)]

    def add(self, batch, grade):
        label = LABELS.index(grade)
        self.reference.add([(a, c) for a, (c, _) in batch], grade)
        weight = 1.0 / len(batch)
        for alert, frame in batch:
            for table, key in zip(self.tables, layers(alert, frame)):
                table.setdefault(key, [0.0]*3)[label] += weight

    def freeze(self):
        return Model(self.reference.freeze(), tuple({k: tuple(v) for k, v in t.items()}
                                                    for t in self.tables))


class Model:
    def __init__(self, reference, tables):
        self.reference = reference
        self.tables = tables

    def predict(self, alert, frame):
        baseline = self.reference.predict(alert, frame[0])[:3]
        p = baseline[-1]
        forecasts = [p]*4
        for i, key in enumerate(layers(alert, frame)):
            row = self.tables[i].get(key)
            if row:
                total = fsum(row) + MASS
                forecasts[i] = tuple((v + MASS*q)/total for v, q in zip(row, p, strict=True))
        return (*baseline, *forecasts)
