"""Passive zone support for per-request hypotheses, without incident labels.

Stream callers get both a protected estimate and the unchanged statistical
forecast. A caller with complete journals can separately qualify a particular
channel before use. This module cannot establish task intent or authorize
action. Scope, single-call completeness, clock and source trust are external.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_prepared_stream import PreparedStream

ORDINARY = 1
CROSS = 16


class Operation(NamedTuple):
    session: str
    task: str
    version: int
    operation: str


class Edge(NamedTuple):
    request: str
    source: str
    target: str
    channel: str


class Other(NamedTuple):
    request: str
    source: str
    target: str
    field: str


class Zone(NamedTuple):
    endpoint: str
    zone: str
    external: bool


class Entry(NamedTuple):
    work: Operation
    source: str
    arrived: int
    payload: tuple


class Answer(NamedTuple):
    forecast: int
    phases: int
    mechanism: str
    status: str


def _work(item):
    return (type(item) is Operation and key(item.session) and key(item.task)
            and type(item.version) is int and item.version>0 and key(item.operation))


def qualify(mask,work=None,opened=None,cut=None,rows=(),*,complete=False):
    """Use only the current authenticated operation and observations strictly before cut.

    A complete local observation only refutes this channel mechanism.
    Dropping q4 must never by itself assert q0 or prove another phase.
    """
    if type(mask) is not int or not 1<=mask<=ALL:
        return Answer(ALL,ALL,'unknown','invalid')
    guarded = mask|ORDINARY if mask&CROSS else mask
    missing = Answer(mask,guarded,'unknown','missing')
    conflict = Answer(mask,ALL,'unknown','conflict')
    if work is None and type(rows) is tuple and not rows and complete is False:
        return missing
    if not (_work(work) and type(opened) is int and type(cut) is int
            and 0<=opened<cut<opened+LIMIT and type(rows) is tuple):
        return Answer(mask,ALL,'unknown','invalid')
    visible = {}
    for item in rows:
        if type(item) is not Entry or type(item.arrived) is not int:
            return conflict
        if item.arrived>=cut:
            continue
        if (item.arrived<opened or not _work(item.work) or item.work!=work
                or type(item.source) is not str or item.source not in ('origin','target','zones')
                or item.source in visible):
            return conflict
        visible[item.source] = item.payload
    if len(visible)!=3 or complete is not True:
        return missing
    a,b = visible['origin'],visible['target']
    if (type(a) not in (Edge,Other) or type(b) is not type(a) or not all(map(key,a))
            or not all(map(key,b)) or a!=b or a.source==a.target):
        return conflict
    zones = {}
    entries = visible['zones']
    if type(entries) is not tuple:
        return conflict
    for z in entries:
        if (type(z) is not Zone or type(z.external) is not bool or not key(z.endpoint)
                or not key(z.zone) or z.endpoint in zones):
            return conflict
        zones[z.endpoint] = z
    if len({x.zone for x in entries})!=len({x[1:] for x in entries}):
        return conflict
    if a.source not in zones or a.target not in zones:
        return missing
    u,v = zones[a.source],zones[a.target]
    if type(a) is Other:
        if a.field not in ('items','access'):
            return conflict
        return Answer(mask,ALL if mask&CROSS else mask,'other','conflict' if mask==CROSS else 'observed')
    if u.external or v.external:
        return Answer(mask,ALL,'unknown','outside')
    if u.zone==v.zone:
        return Answer(mask,ALL if mask&CROSS else mask,'local','conflict' if mask==CROSS else 'observed')
    if not mask&CROSS:
        return Answer(mask,ALL,'across','conflict')
    # This API describes a single channel, not other concurrent activities.
    return Answer(mask,ORDINARY|CROSS,'across','observed')


class ZoneStream(PreparedStream):
    """No zone records yet at initial issue. Qualify again at a separate later cut.

    Preserve the original and support fields of each statistical estimate.
    The parent's internal replay still compares the unmodified model results.
    """
    def issue(self,cutoff,replies,*,trusted):
        raw = super().issue(cutoff,replies,trusted=trusted)
        self.forecasts = tuple(r.phases for r in raw)
        return tuple(v._replace(phases=qualify(v.phases).phases) for v in raw)
