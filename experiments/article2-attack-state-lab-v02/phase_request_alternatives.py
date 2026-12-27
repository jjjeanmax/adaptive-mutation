"""Passive two-source phase sets for one externally authenticated task revision.

Use PhaseStream's begin, receipt and close protocol. issue returns decisions
whose .phases already includes the onset guard for every possible history.
There is no single guard value shared by all branches. No actuator interface.
"""
from copy import copy
from typing import NamedTuple

from phase_request_streaming import PhaseStream, ALL, LIMIT, Hint
from phase_request_status_pair import Completed, _valid
from phase_request_restored import identity

CAP = 64


class Decision(NamedTuple):
    phases: int = ALL
    histories: int = 0
    overflow: bool = False


def alternatives(event, other, observed, *, allow_single):
    """The service linkage is verified separately, its status may be absent.

    A conflicting binding or duplicate receipt is not a second candidate.
    A lone record can serve as evidence only in the explicit diagnostic.
    """
    if type(observed) is not int or type(allow_single) is not bool:
        return (None,)
    if type(event) is not Completed or (event.code is not None and not _valid(event)):
        return (None,)
    if event.code is None and not _valid(event._replace(code=100)):
        return (None,)
    if event.arrived >= observed:
        return (None,)
    if other is None:
        return (event.code,) if allow_single else (None,)
    if not _valid(other) or other[:4] != event[:4] or not event.arrived <= other.arrived < observed:
        return (None,)
    if event.code is None:
        return (other.code,) if allow_single else (None,)
    return tuple(sorted({event.code, other.code}))


def _key(past):
    track = past.track
    entries = frozenset((s, obj, value) for s, objects in track.objects.items()
                        for obj, value in objects.items())
    return past.start, past.prefix, past.groups, track.tail, track.n, entries


def _fork(past, service):
    # Only the current service can acquire or drop an object at this step.
    # Older values and histories are immutable tuples.
    branch = copy(past)
    branch.track = copy(past.track)
    branch.track.objects = past.track.objects.copy()
    if service in branch.track.objects:
        branch.track.objects[service] = branch.track.objects[service].copy()
    return branch


def _updates(rows):
    if len(rows) == 1:
        field, method, codes = rows[0]
        for code in codes:
            yield [(field, method, code)]
        return
    # In a simultaneous group _Past discards the suffix, origin and object
    # history. Its sole remaining update is whether ANY row marks the group.
    # Construct at most two actual witnesses, independent of input order.
    quiet = []
    loud = []
    for field, method, codes in rows:
        def mark(code):
            return method == 'POST' or (code is not None and not 200 <= code < 300)
        quiet.append((field, method, min(codes, key=mark)))
        loud.append((field, method, max(codes, key=mark)))
    yield quiet
    if loud != quiet:
        yield loud


class _Branches:
    def __init__(self, past):
        self.items = (past,)

    def advance(self, rows):
        if not self.items:
            return
        versions = tuple(_updates(rows))
        if len(versions) == len(self.items) == 1:
            self.items[0].append(versions[0])
            return
        out = {}
        for history in self.items:
            for version in versions:
                child = _fork(history, version[0][0].service)
                child.append(version)
                out.setdefault(_key(child), child)
                if len(out) > CAP:
                    # No pruning by probability, phase, arrival order or source.
                    self.items = ()
                    return
        self.items = tuple(out.values())

    def estimate(self, field, choice, mask, single, tables):
        if not self.items:
            return Decision(ALL, 0, True)
        phases = 0
        for history in self.items:
            phases |= history.estimate(field, choice, mask, single, tables).phases
            if phases == ALL:
                break
        return Decision(phases, len(self.items))


class AlternativeStream(PhaseStream):
    """Keep both valid statuses on disagreement. Neither source has priority."""

    def __init__(self, *args, allow_single=False, **kwargs):
        if type(allow_single) is not bool:
            raise ValueError('invalid single-source policy')
        super().__init__(*args, **kwargs)
        self._single = allow_single

    def _advance(self, name, tick, observed):
        item = self._waiting.pop(name, None)
        if item is None:
            return
        when, entries = item
        rows = []
        for field, event in entries:
            request, _ = identity(field)
            other = self._inbox.pop(request)
            codes = alternatives(event, other, observed, allow_single=self._single)
            method = field.method if type(field) is Hint else field.query.method
            rows.append((field, method, codes))
            self.counts['seen'] += 1
            if len(codes) == 2:
                self.counts['conflicts'] += 1
            elif codes == (None,):
                self.counts['missing'] += 1
            elif other is None or event.code is None:
                self.counts['single'] += 1
            else:
                self.counts['paired'] += 1
        if tick-when > LIMIT:
            self._past.pop(name, None)
            return
        past = self._past[name]
        if not isinstance(past, _Branches):
            self._past[name] = past = _Branches(past)
        past.advance(rows)

    def issue(self, cutoff, replies, *, trusted):
        estimates = super().issue(cutoff, replies, trusted=trusted)
        if not self.valid:
            return (Decision(),)*len(estimates)
        return tuple(v if type(v) is Decision else Decision(v.phases, 1)
                     for v in estimates)
