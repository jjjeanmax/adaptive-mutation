"""Count distinct closed groups for one verified task version.

A service history may contain simultaneous requests. Evidence for the
next group is order independent, and is never evidence about intent.
No actuation. The caller authenticates task changes, links and codes.
"""
from typing import NamedTuple

from phase_request_history import LIMIT
from phase_request_service_history import History
from phase_request_restored import identity


class Prior(NamedTuple):
    read: bool = True
    batches: int = 0
    recent: int = 0
    posts: int = 0

    def alternatives(self):
        return (self.read and self.batches < 1,
                self.read and self.batches < 2,
                self.read and self.recent < 2,
                self.read and self.posts < 2)


class GroupHistory:
    """Never use another member of the open group to amend a prediction."""

    def __init__(self):
        self._order = History()
        self._rows = {}
        self._batch = None

    @property
    def valid(self):
        return self._order.valid

    def _prior(self, name):
        at, row = self._rows.get(name, (self._order.last, Prior()))
        if self._order.last - at > LIMIT:
            return row._replace(recent=0)
        return row

    def begin(self, tick, fields, *, complete):
        ctx = self._order.begin(tick, fields, complete=complete)
        if not self.valid:
            self._rows.clear()
            self._batch = None
            return (None,) * len(ctx)
        self._batch = {}
        out = []
        for field, info in zip(fields, ctx, strict=True):
            rid, name = identity(field)
            self._batch[rid] = name, info.method
            out.append(self._prior(name)._replace(read=info.method == 'GET'))
        return tuple(out)

    def close(self, links, status, *, verified):
        batch, self._batch = self._batch, None
        if not self._order.close(links, status, verified=verified):
            self._rows.clear()
            return False

        # History.close validates disjoint, acyclic chains of API rotations.
        # Each component counts at most once, even with multiple codes.
        move, flags = {}, {}
        for rid, after in links:
            owner, method = batch[rid]
            if owner != after:
                move[owner] = after
            code = status.get(rid)
            failed = type(code) is int and 100 <= code <= 599 and not 200 <= code < 300
            flags[owner] = flags.get(owner,0) | (1 if method=='POST' else 0) | (2 if failed else 0)
        for root in flags.keys() - set(move.values()):
            old = self._prior(root)
            merged, current = 0, root
            while current in flags:
                merged |= flags[current]
                self._rows.pop(current,None)
                if current not in move:
                    break
                current = move[current]
            extra = int(bool(merged))
            self._rows[current] = self._order.last, Prior(
                True, min(2,old.batches+extra), min(2,old.recent+extra),
                min(2,old.posts+(merged & 1)))
        return True
