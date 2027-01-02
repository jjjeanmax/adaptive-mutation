"""Expand only reserve answers using labelled operation suffixes from validation."""
from types import MappingProxyType

from phase_request_graph402 import ALL, _check_op


DEPTH = 4
ARCHIVES = ('r04', 'r05')
METHODS = ('joint', 'union', 'pooled', 'separate', 'common', 'replicated')


def _suffixes(word):
    for i in range(len(word)):
        yield word[i:]


class Calibration:
    """Every occurrence contributes its label. Count distinct records, not windows."""
    def __init__(self):
        self._data = {name: {} for name in ARCHIVES}
        self._seen = set()

    def add(self, archive, record, lines):
        if archive not in ARCHIVES or type(record) is not int or record < 0:
            raise ValueError('expected a validation record')
        identity = archive, record
        if identity in self._seen:
            raise ValueError('duplicate record')
        local = {}
        for line in lines:
            word = ()
            for op, q in line:
                _check_op(op)
                if type(q) is not int or not 0 <= q < 6:
                    raise ValueError('invalid phase')
                word = (*word[-DEPTH:], op)
                for key in _suffixes(word):
                    local[key] = local.get(key, 0) | (1 << q)
        if not local:
            raise ValueError('empty record')
        self._seen.add(identity)
        table = self._data[archive]
        for key, mask in local.items():
            old, n = table.get(key, (0, 0))
            table[key] = (old | mask, n + 1)

    def freeze(self):
        tables = tuple(MappingProxyType(dict(self._data[name])) for name in ARCHIVES)
        if not all(tables):
            raise ValueError('both validation archives required')
        return Guard(tables)


class Guard:
    def __init__(self, tables):
        self.tables = tables

    def stream(self):
        return Stream(self)

    def masks(self, word):
        # Walk from the longest available suffix to the current operation alone.
        pooled = left = right = common = replicated = 0
        for key in _suffixes(word):
            a, n = self.tables[0].get(key, (0, 0))
            b, m = self.tables[1].get(key, (0, 0))
            pooled = pooled or (a | b)
            left = left or a
            right = right or b
            if min(n, m):
                common = common or (a | b)
            if min(n, m) >= 2:
                replicated = a | b
                break
        return (pooled or ALL, (left or ALL) | (right or ALL),
                common or ALL, replicated or ALL)


class Stream:
    """One lane. Never feed an expanded answer into the next prediction."""
    def __init__(self, guard):
        self.guard = guard
        self._word = ()

    def issue(self, primary, backup, joint, simple):
        for op in primary, backup:
            if op is not None:
                _check_op(op)
        if primary and backup and primary != backup:
            raise ValueError('sources disagree')
        op = primary or backup
        if any(type(x) is not int or not 0 <= x <= ALL or bool(x) != bool(op)
               for x in (joint, simple)):
            raise ValueError('invalid answer or visibility')
        if not op:
            self._word = ()
            return (0,) * len(METHODS)
        self._word = (*self._word[-DEPTH:], op)
        if primary:
            return (joint,) * len(METHODS)
        return (joint, joint | simple, *(joint | m for m in self.guard.masks(self._word)))
