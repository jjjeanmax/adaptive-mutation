"""An issuer-local immutable capability. Requires exclusive work ownership.

The issuer passes the original Program object to the executor. A replacement
must publish a fresh object. Never serialize this capability or trust a client
to issue one. The diagnostic unbound field is not an allowed decision.
"""
from typing import NamedTuple

import phase_prepared_result as m


class Forecast(NamedTuple):
    kinds: tuple
    roles: tuple
    stop: bool = False


MISSING = Forecast(m.UNKNOWN,(1,63,63,63,63,63,63))


class Prepared(NamedTuple):
    work: m.Program
    observed: int
    expires: int
    valid: Forecast
    stale: Forecast


def bind(work,observed,expires):
    ready = m.prepare(work,observed,expires)
    if not ready:
        return None
    kinds = ready.predictions
    roles = tuple(m.conditional(work.order,k) for k in kinds)
    old = roles[2]
    valid = Forecast(kinds,(1,*roles,m.cautious(kinds[2]),old))
    stale = Forecast(m.UNKNOWN,(1,63,63,63,63,63,old))
    return Prepared(work,observed,expires,valid,stale)


def select(ticket,work,invoked,now):
    """Issue only against the locally held object at invocation. No structural fallback."""
    if type(ticket) is not Prepared or len(ticket)!=5:
        return MISSING
    if (ticket.work is work and type(invoked) is int and type(now) is int
            and ticket.observed < invoked <= now < ticket.expires
            and now-invoked < m.BUDGET_NS):
        return ticket.valid
    return ticket.stale


class Receiver:
    """One local mailbox, owned by a single consumer and scoped to one call."""
    __slots__ = ('_work','_forecast')

    def __init__(self,work):
        self._work = work
        self._forecast = None

    def receive(self,work,forecast):
        if work is not self._work or self._forecast is not None or type(forecast) is not Forecast:
            raise ValueError('invalid delivery')
        self._forecast = forecast

    @property
    def forecast(self):
        return self._forecast
