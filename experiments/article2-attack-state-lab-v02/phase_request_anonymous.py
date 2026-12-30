"""Passive prefix inference for one or two known serial, anonymous callers.

Supply an operation first, its service outcome second, and only then the
matching client's return (possibly after another service observation).
No times, identities of current callers, or phase labels are inputs.
An inconsistent log must stop the replay; do not silently reset history.
"""
from copy import copy
from dataclasses import dataclass
from functools import reduce
from operator import or_

from phase_request_adjacent_errors import Stream, m


@dataclass(frozen=True)
class Forecast:
    masks: tuple
    counts: tuple

    def union(self):
        return reduce(or_, self.masks)

    def conditional(self, lane, bits=None):
        """Sensitivity only. Which histories would a verified ordinal select?"""
        if type(lane) is not int or not 0 <= lane < len(self.masks) or not self.masks[lane]:
            raise ValueError("impossible caller")
        if bits is not None and (type(bits) is not int or not 0 <= bits <= 64):
            raise ValueError("invalid width")
        mask = -1 if bits is None else (1 << bits) - 1
        return reduce(or_, (v for n, v in zip(self.counts, self.masks, strict=True)
                            if (n ^ self.counts[lane]) & mask == 0))


def _fork(state):
    # Adjacent and CalibratedStream store prefix state in immutable tuples.
    # The read-only lookup tables are intentionally shared.
    if type(state) is not Stream or state._pending is not None:
        raise ValueError("idle adjacent stream required")
    cloned = copy(state)
    cloned._stream = copy(state._stream)
    return cloned


class Anonymous:
    """Keep assignment paths only within the current busy period.

    Marginalise completed blocks by common ordinal, never by request time.
    Drop mode skips every previously unassigned operation, including
    identical operations whose caller was ambiguous. Counts are separate.
    """
    def __init__(self, model, size=2, *, drop=False, limit=1024):
        if type(size) is not int or size not in (1, 2) or type(drop) is not bool:
            raise ValueError("one or two serial callers required")
        if type(limit) is not int or limit < 1:
            raise ValueError("invalid path limit")
        self.base = [model.stream() for _ in range(size)]
        self.counts = [0] * size
        self.numbers = [0] * size
        self.drop, self.limit = drop, limit
        self.paths = [((None,) * size, ((),) * size)]
        self.issued = None
        self.block = []
        self.uncertain = self.common = self.method = self.gaps = 0

    def issue(self, verb, op):
        if self.issued is not None or op is None:
            raise ValueError("missing outcome or operation")
        m.choices(verb, op)
        answers = [0] * len(self.base)
        options = []
        for pending, history in self.paths:
            for lane, busy in enumerate(pending):
                if busy is not None:
                    continue
                candidate = _fork(self.base[lane])
                i = self.numbers[lane]
                for index in history[lane]:
                    method, kind, status = self.block[index]
                    candidate.issue(i, method, kind)
                    candidate.finish(status)
                    i += 1
                answers[lane] |= candidate.issue(i, verb, op)
                new = list(pending)
                new[lane] = len(self.block)
                options.append((tuple(new), history))
        if not options or len(options) > self.limit or len(self.block) >= self.limit:
            raise ValueError("inconsistent concurrency or resource bound reached")
        self.issued = (verb, op, options)
        return Forecast(tuple(answers), tuple(self.counts))

    def observe(self, status):
        if self.issued is None:
            raise ValueError("no open service observation")
        m._check_status(status)
        verb, op, self.paths = self.issued
        self.block.append((verb, op, status))
        self.issued = None

    def returned(self, lane, status):
        if self.issued is not None or type(lane) is not int or not 0 <= lane < len(self.base):
            raise ValueError("invalid return")
        m._check_status(status)
        options = []
        for pending, history in self.paths:
            index = pending[lane]
            if index is None or self.block[index][2] != status:
                continue
            new, done = list(pending), list(history)
            new[lane] = None
            done[lane] += (index,)
            options.append((tuple(new), tuple(done)))
        if not options:
            raise ValueError("no compatible assignment")
        self.counts[lane] += 1
        self.paths = options
        if all(x is None for x in options[0][0]):
            self._commit()

    def _commit(self):
        for lane, stream in enumerate(self.base):
            for indices in zip(*(h[lane] for _, h in self.paths), strict=True):
                calls = [self.block[i] for i in set(indices)]
                verb, op, status = calls[0]
                if len(calls) > 1:
                    self.uncertain += 1
                    if self.drop:
                        continue
                    if any(c[0] != verb for c in calls):
                        self.gaps += 1
                        self.numbers[lane] += 1
                        continue
                    if any(c[1] != op for c in calls):
                        op = None
                        self.method += 1
                    else:
                        self.common += 1
                stream.issue(self.numbers[lane], verb, op)
                stream.finish(status)
                self.numbers[lane] += 1
        self.block.clear()
        self.paths = [(self.paths[0][0], ((),) * len(self.base))]
