"""One-way expansion for observed mistakes at labelled phase boundaries.

Training consumes calibration records only. Inference has no access to the
reference, stream owner, timestamps, current response or future evidence.
"""
from collections import Counter
from types import MappingProxyType

from phase_request_calibrated import Calibrated, _valid, m


def _keys(previous, op, answer):
    if not _valid(answer):
        raise ValueError("invalid answer")
    if previous is None or op is None:
        return ()
    last_op, last_status, last_answer = previous
    m._index(op)
    m._index(last_op)
    m._check_status(last_status)
    if not _valid(last_answer):
        raise ValueError("invalid prior answer")
    shared = (answer, op, last_op)
    return (shared + (last_status == 200,), shared + (last_status,),
            shared + (last_status, last_answer))


class Errors:
    def __init__(self):
        self._tables = tuple({} for _ in range(3))

    def observe_transition(self, previous, op, answer, truth):
        if type(truth) is not int or not 0 <= truth <= 5:
            raise ValueError("invalid transition label")
        keys = _keys(previous, op, answer)
        bit = 1 << truth
        if not answer & bit:
            for table, key in zip(self._tables, keys):
                table[key] = table.get(key, 0) | bit

    def freeze(self):
        return tuple(MappingProxyType(t.copy()) for t in self._tables)

    def summaries(self):
        return [dict(keys=len(t), multiplicity=dict(Counter(
                    str(value.bit_count()) for value in t.values()))) for t in self._tables]


class Adjacent:
    def __init__(self, base: Calibrated, errors: Errors):
        self._model = base
        self._tables = errors.freeze()

    def stream(self):
        return Stream(self._model.stream(), self._tables)


class Stream:
    def __init__(self, stream, tables):
        self._stream = stream
        self._tables = tables
        self._previous = None
        self._pending = None

    def compare(self, number, method, op):
        answer = self._stream.issue(number, method, op)
        previous = None
        if self._previous is not None and number == self._previous[0]+1:
            previous = self._previous[1:]
        keys = _keys(previous, op, answer)
        self._pending = (number, op, answer)
        if not keys:
            return (answer,)*4
        return (answer, *(answer | table.get(key, 0)
                         for table, key in zip(self._tables, keys, strict=True)))

    def issue(self, number, method, op):
        return self.compare(number, method, op)[-1]

    def finish(self, status, *, confirmed=None):
        self._stream.finish(status, confirmed=confirmed)
        number, op, answer = self._pending
        self._previous = ((number, op, status, answer)
                          if status is not None and op is not None else None)
        self._pending = None
