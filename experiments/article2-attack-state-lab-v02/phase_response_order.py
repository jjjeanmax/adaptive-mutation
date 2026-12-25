"""Passive request inference from ordered prior response sizes, by service format.

No current outcome, role, clock duration, client identity or total count is
a feature. A complete log of lines is not a log of HTTP response sizes.
One instance per trusted namespace and serial owner. Never actuates.
"""
from typing import NamedTuple
from types import MappingProxyType
from phase_request_history import ALL, MIN_SUPPORT, decide, key

PROFILE = 'http-response-bytes-v1'
VIEWS = ('order', 'verbs', 'joint')
WIDTHS = (5, 3, 2)


class Call(NamedTuple):
    request: str
    before: str
    method: str


class End(NamedTuple):
    request: str
    after: str
    size: int | None


class Context(NamedTuple):
    sizes: tuple = ()
    previous: str | None = None

    def append(self, verb, size):
        if size is None:
            return Context((), verb)
        sizes = self.sizes
        if not sizes or sizes[-1] != size:
            sizes = (*sizes, size)[-max(WIDTHS):]
        return Context(sizes, verb)

    def inputs(self, verb):
        def rank(values):
            keys = {x:i for i,x in enumerate(sorted(set(values)))}
            return tuple(keys[x] for x in values)
        order = tuple(rank(self.sizes[-w:]) for w in WIDTHS if len(self.sizes)>=w)
        methods = ((int(self.previous=='POST'),int(verb=='POST')),) if self.previous else ()
        joint = tuple(m+v for m in methods for v in order)
        return order, methods, joint


class Result(NamedTuple):
    phases: int = ALL
    counts: tuple = ()
    reason: str = 'unsupported'


def admissible(phases, *, calibrated, complete):
    """Make failure to establish observation coverage explicit to the caller."""
    if calibrated is not True:
        return Result(reason='unsupported_source')
    if complete is not True:
        return Result(reason='missing_history')
    if type(phases) is not int or not 1<=phases<=ALL:
        return Result(reason='invalid_prediction')
    return Result(phases, (), 'supported')


class Model:
    def __init__(self, tables, thresholds):
        if len(tables)!=3 or len(thresholds)!=3:
            raise ValueError('three views required')
        for table, threshold, widths in zip(tables,thresholds,(WIDTHS,(2,),(7,5,4))):
            if type(threshold) is not int or not 500000<=threshold<=1000001:
                raise ValueError('invalid threshold')
            for k,counts in table.items():
                if (type(k) is not tuple or len(k) not in widths or
                        any(type(x) is not int or x<0 for x in k) or
                        type(counts) is not tuple or len(counts)!=6 or
                        any(type(x) is not int or x<0 for x in counts) or sum(counts)<MIN_SUPPORT):
                    raise ValueError('invalid cell')
        self.tables = tuple(MappingProxyType(dict(t)) for t in tables)
        self.thresholds = tuple(thresholds)

    def query(self, inputs, *, profile, complete):
        guard = admissible(ALL,calibrated=type(profile) is str and profile==PROFILE,
                           complete=complete)
        if guard.reason!='supported':
            return (guard,)*3
        out = []
        for view,table,cut in zip(inputs,self.tables,self.thresholds,strict=True):
            for k in view:
                counts = table.get(k)
                if counts:
                    mask = decide(counts,cut).phases
                    out.append(Result(mask, counts, 'observed' if mask!=ALL else 'ambiguous'))
                    break
            else:
                out.append(Result())
        return tuple(out)


class History:
    """Issue a whole group, then accept only exact ordered completions.

    A missing size breaks the ordered suffix. A lost call or broken binding
    invalidates this entire observer until a fresh period is established.
    """
    def __init__(self):
        self.last = -1
        self.pending = None
        self.valid = True
        self.known = {}
        self.retired = set()
        self.requests = set()

    def _stop(self):
        self.valid = False
        self.pending = None
        self.known.clear()
        self.retired.clear()
        self.requests.clear()
        return False

    def begin(self, tick, calls, *, complete):
        if not (self.valid and self.pending is None and complete is True and
                type(tick) is int and self.last<tick and
                type(calls) is tuple and 0<len(calls)<=4096 and
                len(self.requests)+len(calls)<=65536 and
                all(type(c) is Call and key(c.request) and key(c.before) and
                    type(c.method) is str and c.method in ('GET','POST') and
                    c.request not in self.requests and c.before not in self.retired for c in calls)
                and len({c.request for c in calls})==len(calls)):
            self._stop()
            return None
        self.last = tick
        self.pending = calls
        return tuple(self.known.get(c.before,Context()).inputs(c.method) for c in calls)

    def finish(self, completed):
        if not (self.valid and self.pending is not None and type(completed) is tuple
                and len(completed)==len(self.pending)):
            return self._stop()
        for c,r in zip(self.pending,completed):
            if not (type(r) is End and key(r.request) and r.request==c.request and key(r.after)
                    and (r.size is None or type(r.size) is int and 0<=r.size<2**63)
                    and c.before not in self.retired and r.after not in self.retired
                    and (r.after==c.before or r.after not in self.known)):
                return self._stop()
            state = self.known.pop(c.before,Context())
            if c.before!=r.after:
                self.retired.add(c.before)
            self.known[r.after] = state.append(c.method,r.size)
            self.requests.add(c.request)
        self.pending = None
        return True
