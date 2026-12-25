"""An assigned routine operation is an alternative explanation, not a phase label."""
from typing import NamedTuple
from phase_request_history import Query, key, query_ok, ALL, LIMIT


class Work(NamedTuple):
    session: str
    task: str
    invocation: Query
    destination: str
    registered: int
    expires: int


def valid(w, now):
    return (type(w) is Work and key(w.session) and key(w.task) and
            query_ok(w.invocation) and key(w.destination) and
            type(w.registered) is int and type(w.expires) is int and
            0 <= w.registered < now < w.expires)


def include_routine(mask, ledger, actual, issued, now, *, live):
    """Call only for current, bound predictions. Never drop a possible phase."""
    if not (type(mask) is int and 0 < mask <= ALL and live is True and
            type(issued) is int and type(now) is int and 0 <= issued <= now < issued+LIMIT
            and valid(actual,now) and actual.registered <= issued):
        return ALL
    if (valid(ledger,now) and ledger.registered < actual.registered
            and ledger[:4]==actual[:4]):
        return mask | 1
    return mask
