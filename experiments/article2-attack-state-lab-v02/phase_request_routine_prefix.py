"""Passive prefix check against finite, previously verified routine examples.

Keep the entire history since the last gap, or mark it incompatible.
No truncation can turn an unrecognized long task into a familiar short one.
The parent validates each task branch, linkage, observation group and receipt.
This diagnostic does not authenticate task purpose or change the predictor.
"""
from typing import NamedTuple
from phase_request_prepared_stream import PreparedStream
from phase_request_streaming import Hint, identity, status, LIMIT
from phase_request_routine_history import Window, CROSS, ROUTINE


def signature(method, service, past):
    if not past:
        return None
    ids = {}
    steps = tuple((m, c, ids.setdefault(s,len(ids))) for m,c,s in past)
    return Window(method, steps, ids.setdefault(service,len(ids)))


class Match(NamedTuple):
    baseline: int
    conditional: int
    supported: bool


class RoutinePrefixStream(PreparedStream):
    def __init__(self, scope, *models, routines, uncertainty=0):
        super().__init__(scope, *models, uncertainty=uncertainty)
        self._routines = frozenset(routines)
        if any(type(r) is not Window or not r.steps for r in self._routines):
            raise ValueError('bad routine description')
        self._depth = max((len(r.steps) for r in self._routines), default=0)
        self._paths = {}
        self.matches = ()

    def _stop(self):
        self._paths.clear()
        self.matches = ()
        return super()._stop()

    def _path(self, name, tick, observed):
        item = self._waiting.get(name)
        if item is None or tick-item[0]>LIMIT:
            return ()
        prev = self._paths.get(name, ())
        if prev is None or len(prev)>=self._depth or len(item[1])!=1:
            return None
        field,event = item[1][0]
        code = status(event,self._inbox.get(event.request),observed,verified=True)
        if code is None:
            return None
        method = field.method if type(field) is Hint else field.query.method
        return (*prev, (method,code,field.service))

    def _advance(self, name, tick, observed):
        self._paths[name] = self._path(name,tick,observed)
        super()._advance(name,tick,observed)

    def issue(self, cutoff, replies, *, trusted):
        self.matches = ()
        raw = super().issue(cutoff,replies,trusted=trusted)
        if not self.valid:
            return raw
        if self._pending is not None:
            tick,obs,fields,_,_,_ = self._pending
            lane = fields[0].query.before
            paths = {lane:self._path(lane,tick,obs)}
            owners = {lane:1}
        else:
            _,fields,owners,_ = self._open
            paths = self._paths
        records = []
        for field,row in zip(fields,raw,strict=True):
            lane = identity(field)[1]
            method = field.method if type(field) is Hint else field.query.method
            full = paths.get(lane) if owners[lane]==1 else None
            hit = signature(method,field.service,full) in self._routines
            value = row.phases | ROUTINE if hit and row.phases==CROSS else row.phases
            records.append(Match(row.phases,value,hit))
        self.matches = tuple(records)
        return tuple(r._replace(phases=z.conditional) for r,z in zip(raw,records,strict=True))

    def close(self, links, at, codes, *, verified):
        if not super().close(links,at,codes,verified=verified):
            return False
        # The parent has collapsed same-tick rotations into a single chain.
        # Save only the chain root's prior prefix. Its last group is pending.
        for after in {link.after for link in links}:
            item = self._waiting.get(after)
            if item is None:
                continue
            rows = item[1]
            previous = self._paths.pop(rows[0][1].before, ())
            for _,event in rows[1:]:
                self._paths.pop(event.before,None)
            self._paths[after] = previous if len(rows)==1 else None
        return True
