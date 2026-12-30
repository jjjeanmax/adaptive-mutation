"""Trace queue lineage and a previous store transition for one live work item.

Experimental features for PLAN371. No authorization or six-way decision.
Both histories are collected before the read. No destination of that read
is an input. An absent observation never certifies routine use.
"""
from enum import Enum, auto


class Origin(Enum):
    SCHEDULE = auto()
    RESPONSE = auto()
    UNKNOWN = auto()


class Change(Enum):
    SETTLED = auto()
    EXTENDED = auto()
    UNKNOWN = auto()


class WorkOrigin:
    """One bounded job generation. Unique local tokens identify actual copies."""

    def __init__(self, generation):
        if type(generation) is not bytes or not generation:
            raise ValueError('missing job generation')
        self._generation = generation
        self._items = {}
        self._started = False
        self._closed = False

    def _record(self, token, resource, source):
        if self._closed or type(token) is not bytes or not token or token in self._items:
            raise ValueError('closed job or invalid item identity')
        if type(resource) is not bytes or not resource:
            raise ValueError('missing resource version')
        self._items[token] = resource, source

    def pending(self, token, resource):
        if self._started:
            raise ValueError('cannot add a pre-existing item retrospectively')
        self._record(token, resource, Origin.SCHEDULE)

    def returned(self, token, resource):
        self._started = True
        self._record(token, resource, Origin.RESPONSE)

    def derive(self, token, resource, parents):
        """Propagate only observed, exact resource/version copies."""
        self._started = True
        if type(parents) is not tuple or any(type(p) is not bytes for p in parents):
            raise ValueError('invalid parent list')
        sources = {self.selected(self._generation, p, resource) for p in parents}
        self._record(token, resource, sources.pop() if len(sources) == 1 else Origin.UNKNOWN)

    def selected(self, generation, token, resource):
        if (self._closed or type(generation) is not bytes or generation != self._generation
                or type(token) is not bytes or type(resource) is not bytes):
            return Origin.UNKNOWN
        key, source = self._items.get(token, (None, Origin.UNKNOWN))
        return source if resource == key else Origin.UNKNOWN

    def close(self):
        self._closed = True
        self._items.clear()


def observed_change(before, after):
    """Sizes of the outstanding reconciliation set and the known edge set."""
    for snapshot in (before, after):
        if snapshot is None:
            return Change.UNKNOWN
        if type(snapshot) is not tuple or len(snapshot) != 2 or any(
                type(n) is not int or n < 0 for n in snapshot):
            raise ValueError('invalid local counters')
    delta = tuple(y-x for x,y in zip(before, after))
    return {(-1, 0): Change.SETTLED, (0, 1): Change.EXTENDED}.get(delta, Change.UNKNOWN)


def diagnostic(origin, change):
    """Binary challenge only. Return separate hypotheses and agreement."""
    if not isinstance(origin, Origin) or not isinstance(change, Change):
        raise ValueError('unknown evidence')
    by_item = {Origin.SCHEDULE: 1, Origin.RESPONSE: 8}.get(origin, 9)
    by_store = {Change.SETTLED: 1, Change.EXTENDED: 8}.get(change, 9)
    return by_item, by_store, by_item | by_store


def preserve(mask):
    """Matched ambiguity in an open phase set. Never remove any existing bit."""
    if mask is None:
        return 63
    if type(mask) is not int or not 1 <= mask <= 63:
        raise ValueError('invalid phase set')
    return mask | 9
