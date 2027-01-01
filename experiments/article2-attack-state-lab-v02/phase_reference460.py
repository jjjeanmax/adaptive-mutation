"""Passive per-task use of service references. No outcome, phase or role input.

Use only when the service resolves an opaque reference before reading the
value. Transfer scope is one issuing job and one consuming job generation.
A foreign reference is evidence about a dependency, not proof of intent.
"""
from functools import lru_cache

from phase_neighbour455 import WIDTH, validate
from phase_marginal447 import maximum

ALL = 63
NAMES = ('anchored', 'source', 'transfer', 'compatible')
LOCAL, BRIDGED, UNLINKED, UNKNOWN = range(4)


class References:
    """Immutable origin at issue, explicit transfers keyed by that issue."""

    def __init__(self):
        self._data = {}
        self._transfers = set()

    @staticmethod
    def _key(k):
        if type(k) is not int or k < 0:
            raise ValueError('invalid identifier')

    def issue(self, ref, owner, record):
        for k in (ref, owner, record):
            self._key(k)
        if ref in self._data:
            raise ValueError('duplicate reference')
        self._data[ref] = owner, record

    def transfer(self, ref, issuer, receiver):
        for k in (ref, issuer, receiver):
            self._key(k)
        if ref not in self._data or self._data[ref][0] != issuer or issuer == receiver:
            raise ValueError('not a transfer by the source')
        self._transfers.add((ref, receiver))

    def resolve(self, ref):
        self._key(ref)
        return self._data[ref][1]

    def relationship(self, ref, job, *, complete=True):
        self._key(ref)
        self._key(job)
        if complete is not True or ref not in self._data:
            return UNKNOWN
        if self._data[ref][0] == job:
            return LOCAL
        return BRIDGED if (ref, job) in self._transfers else UNLINKED


class OriginEstimator:
    def __init__(self, examples, baseline):
        self._baseline = baseline
        table = {}
        for history, op, q in examples:
            validate(history, op)
            if type(q) is not int or q not in range(6):
                raise ValueError('invalid label')
            if q:
                for size in range(len(history)+1):
                    table.setdefault((history[len(history)-size:],op), [0]*6)[q] += 1
        self._table = {k:tuple(v) for k,v in table.items()}

    @lru_cache(maxsize=8192)
    def _focus(self, h, op):
        for i in range(len(h)+1):
            votes = self._table.get((h[i:],op))
            if votes:
                # Direct classifier uses the identical observations and rows.
                return maximum(votes), 2*(votes[3]+votes[4]) > sum(votes)
        return ALL-1, False

    def issue(self, history, op, link):
        validate(history, op)
        if type(link) is not int or link not in range(4):
            raise ValueError('invalid relationship')
        previous = self._baseline(history, op)
        if link == UNKNOWN:
            return (previous, ALL, ALL, ALL), False, False
        state, binary = self._focus(history, op)
        source = 1 if link == LOCAL else state
        transfer = state if link == UNLINKED else 1
        # The conservative alternative admits both normal work with an
        # unrecorded transfer and a secondary use of an authorised transfer.
        return (previous, source, transfer, state | 1), link == UNLINKED, link == UNLINKED and binary


class Line:
    """One sequential task. A change of subtask does not reset its history."""
    def __init__(self, model):
        self.model = model
        self.history = ()
        self.pending = None

    def issue(self, op, link):
        if self.pending is not None:
            raise ValueError('overlapping tasks need separate histories')
        result = self.model.issue(self.history, op, link)
        self.pending = op
        return result

    def finish(self, status):
        if self.pending is None:
            raise ValueError('no request to close')
        updated = self.history[1-WIDTH:] + ((self.pending,status),)
        validate(updated, self.pending)
        self.history, self.pending = updated, None
