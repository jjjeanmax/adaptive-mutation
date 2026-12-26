"""Passive operation after object loss. Never resolve a tie by order.

The sensor may retain one bit of equality with the receiver's closed window.
No object from a partially observed request is stored or committed.
"""
from typing import NamedTuple

from phase_request_projected import ALL, Observer as Base, Partial, project, singleton
from phase_request_recovery import Missing


class Hint(NamedTuple):
    request: str
    before: str
    method: str
    service: int
    repeated: bool | None = None


class Decision(NamedTuple):
    base: int = ALL
    projected: int = ALL
    resilient: int = ALL
    enriched: int = ALL


def recent(windows, service):
    """Any feasible ordering counts. Consume closed, visible events only."""
    return frozenset(x.query.resource for w in windows for x in w.last
                     if x.service == service)


def conditioned(table, tick, method, service, seen, repeated):
    # Every recent item is explicit in the prepared schedule. The residual
    # class (-1) and the new object class (None) can only be non-repeats.
    if repeated is None:
        return project(table, tick, method, service)
    if (type(repeated) is not bool or not table or type(service) is not int
            or service < 0 or type(method) is not str or method not in ('GET','POST')):
        return ALL
    row = table.get(service, table[None])
    if not seen.issubset(row) or -1 in seen or None in seen:
        return ALL
    allowed = {k: v for k,v in row.items() if (k in seen) == repeated}
    if not allowed:
        return ALL
    return project({None: allowed}, tick, method)


def at_most_one(table, tick, method, service):
    """Allow one incorrect field out of method and service, ignoring the bit."""
    return singleton(project(table, tick, method) | project(table, tick, None, service))


class Observer(Base):
    def begin(self, tick, calls, *, complete):
        if type(calls) is not tuple or not 1 <= len(calls) <= 4096:
            self._stop()
            return (Decision(),) * (len(calls) if type(calls) is tuple else 1)
        sanitized = []
        for v in calls:
            if type(v) is Hint:
                if (v.method is None or v.service is None or
                        v.repeated is not None and type(v.repeated) is not bool):
                    self._stop()
                    return (Decision(),)*len(calls)
                v = Partial(*v[:4])
            sanitized.append(v)
        estimates = super().begin(tick, tuple(sanitized), complete=complete)
        if not self.valid:
            return (Decision(),)*len(calls)
        results = []
        for v,answer in zip(calls, estimates, strict=True):
            if type(v) is Hint:
                table = self.ready.get(v.before)
                seen = recent(self.windows.get(v.before, ()), v.service)
                bit = conditioned(table, tick, v.method, v.service, seen, v.repeated)
                safe = at_most_one(table, tick, v.method, v.service)
                results.append(Decision(answer.base, answer.chosen, safe, singleton(bit)))
            elif type(v) in (Partial, Missing):
                results.append(Decision(answer.base, answer.chosen, ALL, answer.chosen))
            else:
                results.append(Decision(*(answer.chosen,)*4))
        return tuple(results)
