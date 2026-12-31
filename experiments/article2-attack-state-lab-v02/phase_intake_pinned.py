"""Cached passive projection on *identical immutable* snapshots.

One trusted single-process stream. Values originate in the just-committed
SQLite row. The caller supplies the fresh integer execution ID from that
same transaction. Do not feed untrusted Python objects or unverified rows.
Every changed input object forces revalidation, including A -> B -> A.
"""
from phase_intake_return import Snapshot, Context, project
from phase_accepted_use import UNKNOWN, Evidence, positive, well_formed, Reservation


class Pinned:
    __slots__ = ('_one','_two','_key','_branches','_open')
    def __init__(self):
        self.reset()

    def reset(self):
        self._one = self._two = self._key = None
        self._branches = {}
        self._open = UNKNOWN

    def _refresh(self, base, second):
        self.reset()
        if (type(base) is not Snapshot or type(second) is not Snapshot
                or type(base.reservation) is not Reservation):
            return False
        rec = base.reservation
        s = rec.scope
        if not well_formed(s) or not positive(rec.slot):
            return False
        core = (*s.key,*s[1:],rec.slot)
        # A cache entry may only refer to deeply immutable structured values.
        # For other inputs use the uncached implementation.
        for snapshot in (base,second):
            r = snapshot.reservation
            if (type(r) is not Reservation or not well_formed(r.scope) or not positive(r.slot)
                    or type(r.roots) is not tuple or not all(positive(x) for x in r.roots)
                    or type(snapshot.allowed) is not tuple
                    or not all(well_formed(x) for x in snapshot.allowed)
                    or type(snapshot.roots) is not tuple or
                    not all(type(p) is tuple and len(p)==2 and positive(p[0]) and
                            type(p[1]) is bool for p in snapshot.roots)):
                return False
        if (rec.scope!=second.reservation.scope or rec.slot!=second.reservation.slot
                or not rec.roots or len(rec.roots)>32):
            return False
        stub = Context(1,base)
        self._branches = {k:project(stub,second,(1,*core,k)) for k in rec.roots}
        item = next(iter(self._branches.values()))
        self._open = Evidence(item.scope,item.by_operation,item.by_operation,item.by_operation)
        self._one,self._two,self._key = base,second,core
        return True

    def consume(self, execution, base, second, row):
        if (type(row) is not tuple or len(row)!=11 or type(execution) is not int
                or execution<=0 or type(row[0]) is not int or row[0]!=execution):
            return UNKNOWN
        if base is not self._one or second is not self._two or self._key is None:
            if not self._refresh(base,second):
                return project(Context(execution,base),second,row)
        # Exact Python integer semantics are required: True and 1 compare equal.
        if (type(row[1]) is not int or type(row[2]) is not int or type(row[3]) is not int
                or type(row[4]) is not int or type(row[5]) is not int or type(row[6]) is not int
                or type(row[7]) is not int or type(row[8]) is not int or type(row[9]) is not int
                or type(row[10]) is not int or row[10]<=0 or row[1:10]!=self._key):
            return UNKNOWN
        return self._branches.get(row[10],self._open)
