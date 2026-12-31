"""Use the roster fingerprint at dequeue in a certified two-job universe.

Projection describes a frozen execution, not continuing authority. A newer
directive can make a queued execution unauthorized without changing who will
receive its data. A trusted, complete iterator and distinct positive integer
job keys are essential. Never infer intent or authorize an action from this.
"""
from phase_roster411 import Answer, UNKNOWN, _pos, _valid


class Execution:
    __slots__ = ('_key', '_low', '_high', '_left', '_right', '_both', '_rev', '_jobs')

    def __init__(self, scope, phases, *, closed):
        if (not _valid(scope) or type(closed) is not bool
                or type(phases) is not tuple or len(phases) != 2
                or not _pos(phases[0]) or not _pos(phases[1])
                or phases[0] > 63 or phases[1] > 63):
            raise ValueError('bad source or historical phase')
        self._key = scope[:5] if closed else None
        a, b = scope.jobs
        self._low, self._high = (a,b) if a < b else (b,a)
        one = Answer(1, 1, (phases[0], 0), 1)
        two = Answer(2, 2, (0, phases[1]), 1)
        self._left, self._right = (one,two) if a < b else (two,one)
        self._both = Answer(3, 3, phases, 2)
        self._rev = None
        self._jobs = scope.jobs

    def receive(self, row):
        """One new receipt per attempt, directly from SQLite RETURNING.

        row = attempt, op, source, resource, recipient, revision, count, minimum.
        No inference from job key ordering except decoding the subset.
        """
        bound, self._key = self._key, None
        if (bound is None or type(row) is not tuple or len(row) != 8
                or row[:5] != bound or not all(map(_pos, row))):
            return UNKNOWN
        rev, count, lo = row[5:]
        if count == 2 and lo == self._low:
            answer = self._both
        elif count == 1 and lo == self._low:
            answer = self._left
        elif count == 1 and lo == self._high:
            answer = self._right
        else:
            return UNKNOWN
        self._rev = (bound, rev)
        return answer

    def matches(self, scope, revision):
        """Whether the frozen execution still matches an independently read era.

        This does not assert permission or convert a missing update into proof.
        """
        return (self._rev is not None and _valid(scope) and _pos(revision)
                and self._rev == (scope[:5], revision)
                and scope.jobs == self._jobs)
