"""Passive request inference when only a method and/or service survives.

One trusted task version per stream. Project the scheduled observer over
every compatible equality class, with no object, response or label as input.
Preserve the original gap in the history even for a unanimous answer.
"""
from typing import NamedTuple

from phase_request_history import ALL, key
from phase_request_recovery import Missing
from phase_request_schedule import Observer as Scheduled


class Partial(NamedTuple):
    request: str
    before: str
    method: str | None = None
    service: int | None = None


class Decision(NamedTuple):
    base: int = ALL
    union: int = ALL
    chosen: int = ALL


def valid_hint(item):
    return (type(item) is Partial and key(item.request) and key(item.before)
            and (item.method is None or
                 type(item.method) is str and item.method in ('GET','POST'))
            and (item.service is None or type(item.service) is int and item.service >= 0))


def project(table, tick, method=None, service=None):
    """Union of current model outputs. Never commit a hypothetical observation."""
    if (not table or type(tick) is not int or tick < 0
            or method is not None and (type(method) is not str or method not in ('GET','POST'))
            or service is not None and (type(service) is not int or service < 0)):
        return ALL
    # None keys stand for novel services/objects. The -1 object, when
    # present, stands for a previously seen but no longer recent object.
    rows = table.values() if service is None else (table.get(service, table[None]),)
    verbs = (0,1) if method is None else (int(method=='POST'),)
    mask = 0
    for row in rows:
        for entries in row.values():
            for verb in verbs:
                _, fresh, old, spans = entries[verb]
                value = old if any(a <= tick <= b for a,b in spans) else fresh
                mask |= value.chosen
                if mask == ALL:
                    return ALL
    return mask or ALL


def singleton(mask):
    return mask if mask.bit_count()==1 else ALL


class Observer(Scheduled):
    """A missing field is never a guessed method, object, service or history."""

    def begin(self, tick, calls, *, complete):
        if type(calls) is not tuple or not 1 <= len(calls) <= 4096:
            self._stop()
            return (Decision(),) * (len(calls) if type(calls) is tuple else 1)
        sanitized = []
        for v in calls:
            if type(v) is Partial:
                if not valid_hint(v):
                    self._stop()
                    return (Decision(),)*len(calls)
                v = Missing(v.request,v.before)
            sanitized.append(v)
        estimates = super().begin(tick,tuple(sanitized),complete=complete)
        if not self.valid:
            return (Decision(),)*len(calls)
        result = []
        for v, answer in zip(calls, estimates, strict=True):
            if type(v) in (Partial,Missing):
                method,service = (v.method,v.service) if type(v) is Partial else (None,None)
                mask = project(self.ready.get(v.before),tick,method,service)
                result.append(Decision(ALL,mask,singleton(mask)))
            else:
                result.append(Decision(answer.chosen,answer.chosen,answer.chosen))
        return tuple(result)
