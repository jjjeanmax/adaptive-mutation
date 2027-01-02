"""Experimental q0/q3 observation before a numeric catalogue read.

Input is the public *family* of recipient functions on an enumerated domain.
No input number, live output, recipient identity or task label. A partition
that moves with the reference is evidence of a comparison, not of motive.
"""
from threading import Lock

ROUTINE, INSPECT, BOTH = 1, 8, 9


def checked(rows):
    if (type(rows) is not tuple or len(rows) < 2 or
            any(type(r) is not tuple or len(r) != len(rows)
                or any(type(v) is not int for v in r) for r in rows)):
        raise ValueError('expected a square, immutable program')
    return rows


def signature(row):
    """Canonical code of the partition, ignoring output names."""
    classes = {}
    return tuple(classes.setdefault(v, len(classes)) for v in row)


def estimate(rows, warning):
    if rows is None or warning != INSPECT:
        return BOTH
    parts = {signature(row) for row in checked(rows)}
    if any(max(p) == 0 for p in parts):
        return BOTH
    return ROUTINE if len(parts) > 1 else INSPECT


def direct(rows, opened):
    """Independent pair test on the same inputs. Return a disclosure action."""
    if rows is None or not opened:
        return True
    checked(rows)
    if any(all(v == r[0] for v in r) for r in rows):
        return True
    for i in range(len(rows)):
        for j in range(i):
            same = rows[0][i] == rows[0][j]
            if any((row[i] == row[j]) != same for row in rows[1:]):
                return False
    return True


class Pending:
    """Single assignment. Publish at most once. Never wait for a late action.

    The owner and version must be fresh object identities. On re-registration
    or a cancelled assignment an earlier response cannot authorize a read.
    An unfinished observation leaves the original unprotected mode in the
    comparison experiment. No production service uses this prototype.
    """
    def __init__(self, owner, version, clock):
        self._owner, self._version = owner, version
        self._clock = clock
        self._lock = Lock()
        self._ready = None
        self._closed = False

    def cancel(self):
        with self._lock:
            self._closed = True

    def publish(self, owner, version, decision):
        with self._lock:
            if owner is not self._owner or self._closed or version is not self._version:
                return False
            if self._ready is not None:
                raise ValueError('duplicate decision')
            self._ready = (decision, self._clock())
            return True

    def take(self, owner, current, *, fallback):
        with self._lock:
            if self._closed or self._owner is not owner:
                raise ValueError('wrong assignment or already consumed')
            self._closed = True
            if current is not self._version:
                return fallback, None, 'changed'
            if self._ready is None:
                return (0, False), None, 'pending'
            result, stamp = self._ready
            return result, stamp, 'applied'
