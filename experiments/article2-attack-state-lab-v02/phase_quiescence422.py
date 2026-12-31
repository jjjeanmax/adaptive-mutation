"""Passive observation of quiescence on independently enrolled executor lanes.

The source must register every submission before dispatch and seal only
after control has returned to the caller. A completion may arrive later,
even after the lane has accepted another generation. A missing completion
therefore blocks a positive observation until that exact call is accounted
for. An unobserved submission at the end of a generation is undetectable
without the source's coverage guarantee.

An idle snapshot is neither a phase label nor authority to act. It expires
on the next begin. Keep one observer for the lifetime of the source.
"""
from dataclasses import dataclass, field
from threading import Lock


@dataclass
class _Lane:
    generation: int = 0
    next_rank: int = 0
    sealed: bool = True
    covered: bool = True
    pending: set[tuple[int, int]] = field(default_factory=set)

    def require(self, condition):
        if not condition:
            # A gap, replay or contradiction may conceal outstanding work.
            self.covered = False
            raise ValueError("inconsistent lane history")


def _positive(value):
    return type(value) is int and value > 0


class Quiescence:
    """Keep one record per lane plus the still outstanding (generation, rank) pairs.

    Mutations return None. Protocol violations raise ValueError and invalidate
    coverage on the identified lane. Neither a later begin nor a later seal
    repairs lost coverage or closes an externally open admission channel.
    """

    def __init__(self):
        self._lock = Lock()
        self._lanes = {}

    def _record(self, lane, generation):
        if not _positive(lane):
            raise ValueError("invalid lane")
        if lane not in self._lanes:
            self._lanes[lane] = _Lane()
        record = self._lanes[lane]
        record.require(_positive(generation))
        return record

    def begin(self, lane: int, generation: int, *, contained: bool) -> None:
        with self._lock:
            record = self._record(lane, generation)
            record.require(type(contained) is bool and record.sealed
                           and generation == record.generation + 1)
            record.generation = generation
            record.next_rank = 0
            record.sealed = False
            record.covered &= contained

    def submit(self, lane: int, generation: int, rank: int) -> None:
        with self._lock:
            record = self._record(lane, generation)
            record.require(not record.sealed and generation == record.generation
                           and type(rank) is int and rank == record.next_rank)
            record.pending.add((generation, rank))
            record.next_rank += 1

    def done(self, lane: int, generation: int, rank: int) -> None:
        with self._lock:
            record = self._record(lane, generation)
            record.require(type(rank) is int and (generation, rank) in record.pending)
            record.pending.remove((generation, rank))

    def seal(self, lane: int, generation: int, *, admission_closed: bool) -> None:
        with self._lock:
            record = self._record(lane, generation)
            record.require(type(admission_closed) is bool and not record.sealed
                           and generation == record.generation)
            record.sealed = True
            record.covered &= admission_closed

    def idle(self, lane: int, generation: int) -> bool:
        if not _positive(lane) or not _positive(generation):
            return False
        with self._lock:
            record = self._lanes.get(lane)
            return (record is not None and record.generation == generation
                    and record.covered and record.sealed and not record.pending)
