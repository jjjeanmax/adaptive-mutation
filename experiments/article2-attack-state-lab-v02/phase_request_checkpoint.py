"""One local, serialized executor. Consume a checked mask only at its active read.

The handler, engine and consumer share a monotonic clock. The executor must
mint a fresh identity for every call, even on a reused cursor. The live
snapshot comes directly from the executor, never from the phase observer.
No waiting, policy, inferred purpose or remote liveness guarantee.
"""
from time import perf_counter_ns
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, Query, query_ok


class Active(NamedTuple):
    attempt: object
    query: Query
    service: int
    entered: int
    running: bool


class Checkpoint:
    """Bind the primary answer to one attempt. A failed check also consumes it."""

    __slots__ = ('_ticket',)

    def __init__(self, attempt, query, service, opened, mask):
        self._ticket = None
        if (type(attempt) is object and query_ok(query)
                and type(service) is int and service>=0
                and type(opened) is int and opened>=0
                and type(mask) is int and 0<mask<=ALL):
            made = perf_counter_ns()
            if opened<=made<opened+LIMIT:
                self._ticket = attempt,query,service,opened,mask,made

    def take(self, snapshot):
        """snapshot is a synchronous trusted read under executor ownership."""
        ticket,self._ticket = self._ticket,None
        if not ticket or not callable(snapshot):
            return ALL
        attempt,query,service,opened,mask,made = ticket
        try:
            now = snapshot()
        except Exception:
            return ALL
        if not (type(now) is Active and now.attempt is attempt
                and now.running is True and type(now.service) is int
                and now.service==service and query_ok(now.query) and now.query==query
                and type(now.entered) is int and opened<=now.entered):
            return ALL
        received = perf_counter_ns()
        return mask if max(made,now.entered)<=received<opened+LIMIT else ALL
