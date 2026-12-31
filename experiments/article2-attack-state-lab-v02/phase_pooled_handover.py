"""Retain the logical owner of a scheduled read across worker reuse.

The queue and the logical context are observations within one trusted process.
Identity by reference is not authentication. No permissions are granted.
"""
from typing import NamedTuple


class Entry(NamedTuple):
    token: object
    job: object
    phase: int


class Decision(NamedTuple):
    job: object | None
    phases: int


UNKNOWN = Decision(None, 63)


class Assignment:
    """Immutable-in-use candidates with an independent, single-use consumer.

    Each entry describes an already prepared alternative. job and token are
    opaque identity handles, scoped to this process. Use a new token even
    when re-entering the same job. Revoke a job by omitting it from active.
    """
    def __init__(self, candidates):
        self.items = tuple(candidates)
        if not self.items or len(self.items) > 2:
            raise ValueError('one or two alternatives required')
        for item in self.items:
            if (type(item) is not Entry or type(item.phase) is not int
                    or not 1 <= item.phase <= 63
                    or type(item.job) is not object or type(item.token) is not object):
                raise ValueError('invalid entry')
        if len({id(i.token) for i in self.items}) != len(self.items):
            raise ValueError('duplicate dispatch token')
        if len({id(i.job) for i in self.items}) != len(self.items):
            raise ValueError('duplicate logical job')
        self.used = False

    def select(self, context, destination, active):
        """One present channel suffices if trusted. Never infer by exclusion
        from silence. A stale or conflicting channel invalidates the result.
        """
        if self.used or type(active) is not tuple:
            return UNKNOWN
        if context is not None and destination is not None and context is not destination:
            return UNKNOWN
        tag = context if context is not None else destination
        mask = 0
        for item in self.items:
            if not any(j is item.job for j in active):
                continue
            if tag is item.token:
                return Decision(item.job, item.phase)
            mask |= item.phase
        return Decision(None, mask) if tag is None and mask else UNKNOWN

    def consume(self, context, destination, active, offer):
        """Only the serial worker may consume, once, before reading.
        Re-examine live membership and the queued selection at the worker.
        """
        signal = self.select(context, destination, active)
        self.used = True
        if (type(offer) is not Decision or offer.job is not signal.job
                or type(offer.phases) is not int or offer.phases != signal.phases):
            return UNKNOWN
        return signal
