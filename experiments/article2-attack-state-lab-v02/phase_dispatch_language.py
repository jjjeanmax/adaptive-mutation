"""Passive prefix model. One observed synchronous task per instance.

The runtime supplies a complete per-job method sequence. A missing outcome
is explicit. No times, actors, workload names or reference phases at inference.
Candidates are diagnostic observations, not proof of intent or permission.
"""
from collections import defaultdict
from types import MappingProxyType
from typing import NamedTuple

ALL = 63
DEPTH = 32


def _check(ok):
    if not ok:
        raise ValueError('invalid prefix or stale observation')


def _method(m):
    _check(type(m) is int and m in (0, 1))


def extend(prefix, method, status, collapse):
    _method(method)
    _check(status is None or type(status) is int and (status == 0 or 100 <= status <= 599))
    pair = (method, status)
    if status is not None and collapse and prefix and prefix[-1] == pair:
        return prefix
    return prefix[1-DEPTH:] + (pair,)


class Table(NamedTuple):
    collapse: bool
    rows: object

    def answers(self, prefix):
        return tuple(self.rows.get((prefix, m), ALL) for m in (0, 1))


class Learner:
    def __init__(self, *, collapse):
        _check(type(collapse) is bool)
        self.collapse = collapse
        self.counts = defaultdict(set)
        self.masks = defaultdict(int)

    def add(self, recording, prefix, method, phase):
        _method(method)
        _check(type(phase) is int and 0 <= phase <= 5 and
               type(recording) is int and recording >= 0)
        _check(len(prefix) <= DEPTH and all(status is not None for _,status in prefix))
        key = (prefix, method)
        self.counts[key].add(recording)
        self.masks[key] |= 1 << phase

    def freeze(self):
        accepted = {k:v for k,v in self.masks.items() if len(self.counts[k]) >= 2}
        return Table(self.collapse, MappingProxyType(accepted))


class Prepared:
    """Only take the current pair. A delayed or reordered use fails closed."""
    def __init__(self, table):
        self._table = table
        self._prefix = ()
        self._pair = table.answers(())
        self._method = None
        self._valid = True
        self._next = 0

    def alternatives(self):
        _check(self._valid and self._method is None)
        return self._pair

    def take(self, ordinal, method):
        _check(self._valid)
        self._valid = False
        _check(self._method is None and type(ordinal) is int and ordinal == self._next)
        _method(method)
        self._method = method
        self._valid = True
        return self._pair[method]

    def returned(self, ordinal, status):
        _check(self._valid)
        self._valid = False
        _check(type(ordinal) is int and ordinal == self._next and self._method is not None)
        self._prefix = extend(self._prefix, self._method, status, self._table.collapse)
        self._pair = self._table.answers(self._prefix)
        self._next += 1
        self._method = None
        self._valid = True

    def retire(self):
        self._valid = False
