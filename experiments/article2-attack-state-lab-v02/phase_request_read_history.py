"""Passive diagnostic of the ordinary-read alternative to an isolated q1.

One instance per verified task version. A lineage is not a task boundary.
No witness here establishes intent or grants authority. A past event may
only prevent *widening* a previous estimate, never create a new singleton.
"""
from collections import Counter
from typing import NamedTuple

from phase_request_history import ALL, LIMIT
from phase_request_service_history import History
from phase_request_restored import identity


class Witness(NamedTuple):
    read: bool = True
    post: bool = False
    failed: bool = False
    recent_post: bool = False
    recent_failed: bool = False

    def alternatives(self):
        # True means the ordinary explanation has not been ruled out by
        # the particular restricted model. Not a probability of q0.
        return (self.read and not self.post,
                self.read and not (self.post or self.failed),
                self.read and not self.recent_post,
                self.read and not (self.recent_post or self.recent_failed))


def widen(mask, possible):
    if type(mask) is not int or not 1 <= mask <= ALL or type(possible) is not bool:
        return ALL
    return 3 if mask == 2 and possible else mask


class ReadHistory:
    """Issue before close. Only complete server groups may advance state."""

    def __init__(self):
        self._order = History()
        self._rows = {}
        self._batch = None

    @property
    def valid(self):
        return self._order.valid

    def begin(self, tick, fields, *, complete):
        ctx = self._order.begin(tick, fields, complete=complete)
        if not self.valid:
            self._batch = None
            self._rows.clear()
            return (None,) * len(ctx)
        self._batch = {}
        counts = Counter(identity(f)[1] for f in fields)
        output = []
        for field, info in zip(fields, ctx, strict=True):
            rid, name = identity(field)
            last, prev = self._rows.get(name, (tick, Witness()))
            if counts[name] != 1:
                prev = Witness()
            elif tick - last > LIMIT:
                prev = prev._replace(recent_post=False, recent_failed=False)
            self._batch[rid] = name, info.method, prev
            output.append(prev._replace(read=info.method == 'GET'))
        return tuple(output)

    def close(self, links, status, *, verified):
        batch, self._batch = self._batch, None
        if not self._order.close(links, status, verified=verified):
            self._rows.clear()
            return False
        # A chain of rotations within one clock group has no trustworthy
        # internal order. Retire all old evidence for that connected group.
        counts = Counter(name for name, _, _ in batch.values())
        moved_from = set()
        moved_to = set()
        for rid, after in links:
            before = batch[rid][0]
            if before != after:
                moved_from.add(before)
                moved_to.add(after)
        for before in counts:
            self._rows.pop(before, None)
        for rid, after in links:
            before, method, prev = batch[rid]
            if after in moved_from:
                continue
            if (counts[before] != 1 or before in moved_to or
                    (before != after and after in counts)):
                row = Witness()
            else:
                code = status.get(rid)
                failed = type(code) is int and 100 <= code <= 599 and not 200 <= code < 300
                post = method == 'POST'
                row = Witness(True, prev.post or post, prev.failed or failed,
                              prev.recent_post or post, prev.recent_failed or failed)
            self._rows[after] = self._order.last, row
        return True
