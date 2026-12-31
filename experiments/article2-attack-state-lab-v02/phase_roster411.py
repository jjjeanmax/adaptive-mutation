"""Assignment changes before one local read. Passive, closed roster only.

The two candidate tasks are independent streams of work. Their predictions
never determine the roster. Both can consume the same response concurrently.
A trusted application reports which *revision* and *count* reached the job.
The published revision must be immutable and never re-used in this scope.
No access decision, attribution of intent or proof of authenticity is implied.
"""
from typing import NamedTuple

ALL = 63
LEFT, RIGHT, BOTH = 1, 2, 3


class Scope(NamedTuple):
    attempt: int
    operation: int
    source: int
    resource: int
    recipient: int
    jobs: tuple[int, int]


class Notice(NamedTuple):
    scope: Scope
    revision: int
    selected: frozenset[int]


class Applied(NamedTuple):
    scope: Scope
    revision: int
    count: int


class Answer(NamedTuple):
    # Bits 1,2 identify tasks, never phases. must <= actual <= may.
    must: int
    may: int
    phases: tuple[int, int]
    count: int | None
    automatic_defender_action_authorized: bool = False

    @property
    def exact(self):
        return self.must == self.may


UNKNOWN = Answer(0, BOTH, (ALL, ALL), None)


def _pos(x):
    return type(x) is int and x > 0


def _valid(s):
    return (type(s) is Scope and all(map(_pos, s[:5]))
            and type(s.jobs) is tuple and len(s.jobs) == 2
            and all(map(_pos, s.jobs)) and s.jobs[0] != s.jobs[1])


class Pending:
    """One-use delivery to the consumer of this operation.

    Missing, future and conflicting rosters cannot collapse a one-of-two
    choice. With two active distinct jobs in a certified two-job universe,
    their identity is forced even if the corresponding notice is lost.
    """

    __slots__ = ('scope', '_closed', '_answers', '_history', '_used')

    def __init__(self, scope, phases, *, closed):
        if not _valid(scope) or type(closed) is not bool:
            raise ValueError('invalid roster scope')
        if type(phases) is not tuple or len(phases) != 2 or not all(
                _pos(mask) and mask <= ALL for mask in phases):
            raise ValueError('invalid task projections')
        self.scope = scope
        self._closed = closed
        self._answers = (Answer(0, BOTH, phases, 1),
                         Answer(LEFT, LEFT, (phases[0], 0), 1),
                         Answer(RIGHT, RIGHT, (0, phases[1]), 1),
                         Answer(BOTH, BOTH, phases, 2))
        self._history = {}
        self._used = False

    def observe(self, notice):
        if self._used:
            return False
        if not (type(notice) is Notice and _valid(notice.scope)
                and notice.scope == self.scope and _pos(notice.revision)):
            return False
        jobs = self.scope.jobs
        batch = notice.selected
        if not (type(batch) is frozenset and batch and all(map(_pos, batch))
                and batch.issubset(jobs)):
            self._history[notice.revision] = None
            return False
        bits = int(jobs[0] in batch) + 2 * int(jobs[1] in batch)
        if self._history.setdefault(notice.revision, bits) != bits:
            self._history[notice.revision] = None
            return False
        return True

    def receive(self, applied):
        if self._used:
            return UNKNOWN
        self._used = True
        if not (self._closed and type(applied) is Applied and _valid(applied.scope)
                and applied.scope == self.scope and _pos(applied.revision)
                and _pos(applied.count) and applied.count <= 2):
            return UNKNOWN
        if self._history and applied.revision < max(self._history):
            # A higher accepted revision invalidates this snapshot.
            return UNKNOWN
        selected = self._history.get(applied.revision, 0)
        if selected is None or selected and selected.bit_count() != applied.count:
            return UNKNOWN
        if applied.count == 2:
            return self._answers[BOTH]
        return self._answers[selected]
