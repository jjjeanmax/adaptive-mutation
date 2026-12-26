"""Passive diagnostic of the effect of retiring old histories after a gap.

One instance per authenticated task version. A fresh key is for history
isolation only. A pause is neither a verified boundary nor an incident.
"""
from typing import NamedTuple
from phase_request_history import LIMIT
from phase_request_series import Intake, Link
from phase_request_service_history import History
from phase_request_restored import identity


class Group(NamedTuple):
    fields: tuple
    gaps: tuple


class IdleHistory:
    """Remap observation keys only. Keep the original order checks."""

    def __init__(self, *, split):
        if type(split) is not bool:
            raise ValueError('bad mode')
        self._split = split
        self._order = History()
        self._index = {}
        self._updated = {}
        self._count = 0
        self._names = ()

    @property
    def valid(self):
        return self._order.valid

    def _key(self, name):
        if name not in self._index:
            self._count += 1
            self._index[name] = 'line'+str(self._count)
        return self._index[name]

    def begin(self, tick, fields, *, complete):
        self._order.begin(tick, fields, complete=complete)
        if not self.valid:
            return None
        self._names = tuple(identity(f)[1] for f in fields)
        changed = {n for n in self._names if n in self._updated and tick-self._updated[n]>LIMIT}
        if self._split:
            for n in changed:
                del self._index[n]
        out = []
        for f,n in zip(fields, self._names, strict=True):
            token = self._key(n)
            if type(f) is Intake:
                out.append(Intake(f.query._replace(before=token), f.service))
            else:
                out.append(f._replace(before=token))
        return Group(tuple(out), tuple(n in changed for n in self._names))

    def close(self, links, status, *, verified):
        if not self._order.close(links,status,verified=verified):
            return None
        out = tuple(Link(r,self._key(n)) for r,n in links)
        for n in self._names:
            self._updated.pop(n,None)
        for _,n in links:
            if n not in self._order.closed:
                self._updated[n] = self._order.last
        self._names = ()
        return out
