"""One local, non-revocable row commitment for a bounded job.

The owner enrolls an immutable document and its only recipient before start.
The offline sender needs no later owner state. Object identity assumes a
trusted in-process issuer, unique jobs, a shared monotone clock and no
copying or persistence of capabilities. This makes no prediction of intent.
"""
from threading import Lock

from phase_assignment_release import Revision, successor
from phase_row_dependency import _positions
from phase_source_rows import SOURCE, packet


def _positive(x):
    return type(x) is int and x > 0


class _Delivery:
    """One local release point. Even a failed attempt consumes the slot."""
    def __init__(self, key, scope, rows, document, start, end, clock):
        self._key = key
        self._scope = scope
        self._rows = rows
        self._document = document
        self._start = start
        self._end = end
        self._clock = clock
        self._used = False
        self._lock = Lock()

    def release(self, key, job, version, recipient, requested):
        with self._lock:
            if self._used:
                return b""
            self._used = True
            if (self._key is None or key is not self._key or
                    not all(_positive(x) for x in (job, version, recipient)) or
                    self._scope != (job, version, recipient) or not _positions(requested)):
                return b""
            allowed = tuple(x for x in requested if x in self._rows)
            if not allowed:
                return b""
            # Check entry and local release. No claim about time at a remote reader.
            first = self._clock()
            if not _positive(first) or not self._start <= first < self._end:
                return b""
            body = packet(self._document, allowed, 1)
            final = self._clock()
            return body if _positive(final) and first <= final < self._end else b""


class FloorOwner:
    """Create exactly one sender for this revision chain before the job begins.

    Passing None for rows declines the commitment. Revisions may replace
    any other rows, but removing a committed row requires a new job.
    """
    def __init__(self, initial, recipient, rows, document, *, start, end, clock):
        if (type(initial) is not Revision or initial.number != 1 or
                not _positive(recipient) or type(document) is not bytes or
                len(document) != SOURCE.size or not _positive(start) or not _positive(end)
                or start >= end or not callable(clock)):
            raise ValueError("invalid initial scope or interval")
        if rows is not None and (not _positions(rows) or not set(rows) <= set(initial.rows)):
            raise ValueError("invalid committed rows")
        issued = clock()
        if not _positive(issued) or issued >= start:
            raise ValueError("commitment must precede start")
        self._guard = Lock()
        self._current = initial
        self._rows = frozenset(rows or ())
        self._key = object() if rows is not None else None
        self._delivery = _Delivery(self._key, (initial.job, initial.version, recipient),
                                   self._rows, document, start, end, clock)

    @property
    def delivery(self):
        return self._delivery

    @property
    def key(self):
        return self._key

    def amend(self, candidate):
        with self._guard:
            revision = successor(self._current, candidate)
            if not self._rows.issubset(revision.rows):
                raise ValueError("amendment removes committed rows")
            self._current = revision
            return revision
