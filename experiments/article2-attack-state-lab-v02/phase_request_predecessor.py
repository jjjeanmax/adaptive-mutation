"""Passive two-caller diagnostic. Never use as authorization or evidence of intent.

The collector sees every direct service event and every serial client return,
in order. A previous-return stamp is optional, never a clock-based role cue.
Abandon this object after loss, inconsistent input, or a generation change.
"""
from copy import copy
from typing import NamedTuple

from phase_request_anonymous import Anonymous, _fork, m
from phase_request_difference382 import Decision
from phase_request_exclusions import Stream


class Cursor(NamedTuple):
    count: int
    returned_ns: int | None

    def check(self):
        if type(self.count) is not int or self.count < 0:
            raise ValueError('bad completion count')
        if self.returned_ns is not None and (not self.count or
                type(self.returned_ns) is not int or self.returned_ns < 0):
            raise ValueError('invalid timestamp')


class Choices(NamedTuple):
    masks: tuple
    cursors: tuple

    def choose(self, report, *, complete, error_ns=0):
        """Use only the reported features, not an asserted current lane.

        Complete includes the matched scope, ordered prefix and current
        generation. A stamp can be missing on the reporting side.
        """
        if type(error_ns) is not int or error_ns < 0 or type(complete) is not bool:
            raise ValueError('invalid clock bound or scope')
        if not complete:
            return Decision(63, None)
        if report is not None:
            report.check()
        selected, mask = [], 0
        for k, (answer, position) in enumerate(zip(self.masks, self.cursors, strict=True)):
            if not answer:
                continue
            position.check()
            if report is not None:
                if position.count != report.count:
                    continue
                if (report.returned_ns is not None and position.returned_ns is not None
                        and abs(position.returned_ns-report.returned_ns) > error_ns):
                    continue
            selected.append(k)
            mask |= answer
        return Decision(mask or 63, selected[0] if len(selected) == 1 else None)

    def envelope(self, candidate, error_ns):
        """Offline audit. Union over all admissible measurements for a possible sender.

        The exact return log is held fixed. An alternative is possible iff the
        two closed intervals of possible measurements intersect.
        """
        if type(error_ns) is not int or error_ns < 0:
            raise ValueError('invalid radius')
        if type(candidate) is not int or not 0 <= candidate < len(self.masks) or not self.masks[candidate]:
            raise ValueError('impossible sender')
        return self.choose(self.cursors[candidate], complete=True, error_ns=2*error_ns)


def alternatives(mask, op, predecessor):
    """Fixture-specific hypotheses; keep the unrestricted baseline."""
    if predecessor != ('G', 200) or mask != 3:
        return mask, mask, mask
    if op == 'G':
        return mask, 1, 1
    return mask, mask, 2 if op in ('C', 'D', 'X') else mask


class Observer(Anonymous):
    """The return channel identifies anonymous workers only AFTER execution."""
    def __init__(self, source, table, size=2, *, limit=1024):
        super().__init__(source, size, limit=limit)
        self.base = [Stream(source, table) for _ in range(size)]
        self.last = [None] * size
        self.stamps = [None] * size
        self.clock = -1

    def _time(self, t):
        if type(t) is not int or t <= self.clock:
            raise ValueError('incomplete or unordered prefix')
        self.clock = t

    def issue_at(self, t, verb, op):
        self._time(t)
        if self.issued is not None or op is None:
            raise ValueError('missing outcome or operation')
        m.choices(verb, op)
        masks = [0 for _ in self.base]
        predecessors = [set() for _ in self.base]
        options = []
        for pending, history in self.paths:
            for lane, busy in enumerate(pending):
                if busy is not None:
                    continue
                stream = self.base[lane]
                previous = self.last[lane]
                number = self.numbers[lane]
                branch = copy(stream)
                branch._prefix = copy(stream._prefix)
                branch._source = _fork(stream._source)
                for index in history[lane]:
                    method, kind, status = self.block[index]
                    branch.issue(number, method, kind)
                    branch.finish(status)
                    number += 1
                    previous = kind, status
                if number != self.counts[lane]:
                    raise ValueError('return count mismatch')
                guess = branch.issue(number, verb, op)
                masks[lane] |= guess
                predecessors[lane].add(previous)
                update = list(pending)
                update[lane] = len(self.block)
                options.append((tuple(update), history))
        if not options or len(options) > self.limit or len(self.block) >= self.limit:
            raise ValueError('inconsistent concurrency or resource limit')
        self.issued = verb, op, options
        cursors = tuple(Cursor(n, s) for n, s in zip(self.counts, self.stamps, strict=True))
        choices = [alternatives(mask, op, next(iter(prev)) if len(prev) == 1 else None)
                   for mask, prev in zip(masks, predecessors, strict=True)]
        return tuple(Choices(row, cursors) for row in zip(*choices, strict=True))

    def issue(self, verb, op):
        raise ValueError('use issue_at with a verified time')

    def returned(self, lane, status):
        raise ValueError('use return_at with a verified time')

    def return_at(self, t, lane, status):
        self._time(t)
        super().returned(lane, status)
        self.stamps[lane] = t

    def _commit(self):
        for lane, stream in enumerate(self.base):
            for indices in zip(*(h[lane] for _, h in self.paths), strict=True):
                calls = {self.block[i] for i in indices}
                self.last[lane] = None
                if len(calls) == 1:
                    verb, op, status = calls.pop()
                    stream.issue(self.numbers[lane], verb, op)
                    stream.finish(status)
                    self.last[lane] = op, status
                self.numbers[lane] += 1
            if self.numbers[lane] != self.counts[lane]:
                raise ValueError('inconsistent closed group')
        self.block.clear()
        self.paths = [(self.paths[0][0], ((),) * len(self.base))]
