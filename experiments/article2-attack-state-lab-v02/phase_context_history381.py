"""Passive context change diagnostics. Never authorizes a phase or an action.

Input keys are local anonymous observation points. A path is a chain of
integer public identifiers, ordered from observer to endpoint.
The caller supplies snapshots of ONE reference service and, separately,
the observation of that service. The caller must attest their relationship.
"""
from collections import defaultdict
from typing import NamedTuple


class Evidence(NamedTuple):
    endpoint: str
    edge: str
    local_edge: str
    local_path: str
    two_days: str


SAME, NEW, UNKNOWN = "same", "new", "unknown"
EMPTY = Evidence(*(UNKNOWN,) * 5)


def normalize(values):
    if type(values) not in (tuple, list) or not 1 <= len(values) <= 4096:
        return None
    clean = []
    for value in values:
        if type(value) is not int or not 0 < value < 2**32:
            return None
        if not clean or clean[-1] != value:
            clean.append(value)
    return tuple(clean)


def reduce_snapshot(items):
    """Preserve ambiguous and missing path records as unknown."""
    paths = {}
    for point, path in items:
        if type(point) is not str or not point.strip():
            raise ValueError("unscoped observer")
        path = normalize(path)
        if point in paths and paths[point] != path:
            path = None
        paths[point] = path
    return paths


def seen(value, options):
    if not options or value is None:
        return UNKNOWN
    return SAME if value in options else NEW


class ContextHistory:
    """Immutable after enrolment. A path seen before need not be safe."""
    automatic_defender_action_authorized = False

    def __init__(self, past):
        self._end = set()
        self._pairs = defaultdict(set)
        self._local = defaultdict(set)
        self._paths = defaultdict(set)
        self._days = set()
        self._through = -1
        for stamp, items in past:
            if type(stamp) is not int or stamp <= self._through:
                raise ValueError("invalid historical time")
            self._through = stamp
            for point, path in reduce_snapshot(items).items():
                if path is None:
                    continue
                self._end.add(path[-1])
                self._paths[point].add(path)
                if len(path) >= 2:
                    self._days.add(stamp // 86400)
                    self._pairs[path[-2:]].add(stamp // 86400)
                    self._local[point].add(path[-2:])

    def evaluate(self, stamp, items):
        """Return historical consistency separately for each observation."""
        if type(stamp) is not int or stamp <= self._through:
            raise ValueError("history must precede observation")
        out = {}
        for point, path in reduce_snapshot(items).items():
            if path is None:
                out[point] = EMPTY
                continue
            pair = path[-2:] if len(path) > 1 else None
            support = self._pairs.get(pair, ())
            repeat = UNKNOWN
            if len(self._days) >= 2 and pair is not None:
                if not support:
                    repeat = NEW
                elif len(support) >= 2:
                    repeat = SAME
            out[point] = Evidence(seen(path[-1], self._end), seen(pair, self._pairs),
                                  seen(pair, self._local.get(point)),
                                  seen(path, self._paths.get(point)), repeat)
        return out
