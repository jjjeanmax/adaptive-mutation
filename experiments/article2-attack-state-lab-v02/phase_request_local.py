"""Receive immutable local requests, publish phase sets, then observe SQLite entry.

The caller supplies the same frozen intake objects that it would encode for
transport. Neither admission nor classification can consult the timing reference.
"""
from re import compile as regex

from phase_request_history import Query
from phase_request_series import Intake
from phase_request_recovery import Missing
from phase_request_sample import flatten, split, UNKNOWN
from phase_request_sqlite_probe import MAX, WIDTH

_HEX = regex('[0-9a-f]{32}').fullmatch


def admit(calls):
    """Enforce the complete wire domain even though no bytes cross a pipe."""
    if type(calls) is not tuple or not 1 <= len(calls) <= WIDTH:
        raise ValueError('bad group')
    for item in calls:
        if type(item) is Missing:
            a, b = item.request, item.before
        elif type(item) is Intake and type(item.query) is Query:
            q = item.query
            a, b = q.request, q.before
            if (type(item.service) is not int or type(q.resource) is not int
                    or not 0 <= item.service <= MAX or not 0 <= q.resource <= MAX
                    or type(q.method) is not str or q.method not in ('GET', 'POST')):
                raise ValueError('bad fields')
        else:
            raise ValueError('bad intake')
        if type(a) is not str or type(b) is not str or not _HEX(a) or not _HEX(b):
            raise ValueError('bad token')
    return calls


def execute(clock, db, writer, sender, gen, first, n, tick, calls, links):
    """Time local admission from before validation, including observer overhead.

    Both local arms use the identical intake. The synchronous arm pays for an
    entire publication before starting SQLite. Entry and receipt are still
    separate events. This does not imply timeliness relative to a bare read.
    """
    issued = published = ready = started = 0
    payload = None
    opened = clock()
    accepted = admit(calls)
    decoded = clock()
    width = len(accepted)
    if sender is not None:
        started = clock()
        output = sender.begin(tick, accepted, complete=True)
        if not sender.valid or len(output) != width:
            raise ValueError('invalid observer')
        payload = flatten(output)
        issued = clock()
        ready = writer.commit(gen, first, opened, issued, width, payload, triple=True)
        published = clock()
    rows = db.read(4 if sender is not None else 0, gen, first, n, opened, 0, bytes(width))
    before = clock()
    if sender is not None and not (sender.finish(links) and sender.valid):
        raise ValueError('invalid closure')
    closed = clock()
    if len(rows) != width or not opened <= decoded <= before <= closed:
        raise ValueError('bad operation')

    def relative(t):
        return t-opened if t else None

    tape = []
    for j, (attempt, *stamps, mask, present) in enumerate(rows):
        if attempt != first+j or not decoded <= stamps[0] <= stamps[-1] <= before:
            raise ValueError('wrong serial or time')
        if sender is None:
            if mask or present:
                raise ValueError('unexpected publication')
        elif present:
            if split(mask) != tuple(payload[3*j:3*j+3]):
                raise ValueError('wrong result')
        elif mask != UNKNOWN:
            raise ValueError('missing fallback')
        tape.append([*map(relative, stamps), mask, present])
    # No transport. Both transport boundaries equal the opening, including
    # when admission fails. Validation and computing the output are charged.
    meta = (issued, decoded, published, opened, opened, before, closed, ready)
    return (list(map(relative, meta)), tape), relative(started), payload
