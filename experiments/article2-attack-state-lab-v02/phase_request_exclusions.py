"""Passive calibration of missed phases on one trusted sequential stream.

Caller supplies the original, uncorrected answer. Neither calibration errors
nor corrected results affect later histories. No action is authorized here.
"""
from collections import defaultdict
from copy import copy
from types import MappingProxyType
from typing import NamedTuple

from phase_request_calibrated import _valid, m


class Context(NamedTuple):
    col: str
    answer: int
    prior: tuple
    earlier: tuple

    def short(self):
        return self[:3]


class Prefix:
    """Track only received events. Ordinals come from a verified per-line counter."""
    def __init__(self):
        self._number = -1
        self._history = (('start',), ('start',))

    def observe(self, number, method, op, answer):
        if type(number) is not int or number <= self._number:
            raise ValueError('invalid serial')
        if not _valid(answer) or op is None:
            raise ValueError('expected an operation and a phase set')
        m.choices(method, op)
        if number != self._number+1:
            return Context(op, answer, ('gap',), ('gap',))
        return Context(op, answer, *self._history)

    def returned(self, number, method, op, answer, status):
        key = self.observe(number, method, op, answer)
        if status is not None:
            m._check_status(status)
        self._history = ((op, status, answer), key.prior)
        self._number = number


class Corrections(NamedTuple):
    all_positions: object
    replicated: object

    def compare(self, context):
        base = context.answer
        return (base, base | self.all_positions.get(context.short(), 0),
                base | self.replicated.get(context, 0))


class Calibration:
    def __init__(self):
        self._all = defaultdict(int)
        self._votes = defaultdict(set)
        self._protected = set()

    def add(self, archive, record, context, truth):
        if type(archive) is not str or not archive or type(record) is not int or record < 0:
            raise ValueError('distinct source records required')
        if type(truth) is not int or not 0 <= truth <= 5:
            raise ValueError('invalid label')
        if type(context) is not Context or not _valid(context.answer):
            raise ValueError('invalid context')
        bit = 1 << truth
        if not context.answer & bit:
            self._all[context.short()] |= bit
            self._votes[context, bit].add((archive, record))
        elif context.answer == bit:
            self._protected.add(context)

    def freeze(self):
        replicated = defaultdict(int)
        for (key, bit), records in self._votes.items():
            if len(records) >= 2 and key not in self._protected:
                replicated[key] |= bit
        return Corrections(MappingProxyType(dict(self._all)),
                           MappingProxyType(dict(replicated)))


class Stream:
    def __init__(self, source, table):
        self._source = source.stream()
        self._table = table
        self._prefix = Prefix()
        self._pending = None

    def compare(self, number, method, op):
        if self._pending is not None or op is None:
            raise ValueError('busy or unknown operation')
        m.choices(method, op)
        answer = self._source.issue(number, method, op)
        context = self._prefix.observe(number, method, op, answer)
        self._pending = number, method, op, answer
        return self._table.compare(context)

    def issue(self, number, method, op):
        return self.compare(number, method, op)[-1]

    def preview(self, number, method, op):
        """Read a possible request without committing it to this history.

        For immutable-prefix models from 364B and the 368B output table.
        No pending request or cross-task state sharing during a preview.
        """
        from phase_request_adjacent_errors import Stream as Adjacent
        from phase_request_anonymous import _fork
        from phase_request_channel import _Cursor
        if self._pending is not None or op is None:
            raise ValueError('busy or unknown operation')
        source = self._source
        if type(source) is Adjacent:
            branch = _fork(source)
        elif type(source) is _Cursor and source.pending is None:
            branch = copy(source)
            branch.stream = _fork(source.stream)
            branch.counts = source.counts.copy()
        else:
            raise ValueError('unsupported cursor')
        answer = branch.issue(number, method, op)
        context = self._prefix.observe(number, method, op, answer)
        return self._table.compare(context)[-1]

    def finish(self, status):
        if self._pending is None:
            raise ValueError('no active operation')
        if status is not None:
            m._check_status(status)
        self._source.finish(status)
        self._prefix.returned(*self._pending, status)
        self._pending = None
