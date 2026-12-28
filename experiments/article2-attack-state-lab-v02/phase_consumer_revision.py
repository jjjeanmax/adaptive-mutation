"""Join a live wait to the owner's conditional write before a read.

A trusted adapter supplies one atomic, complete owner snapshot per comparison,
an independently registered assignment and the actual suspended consumer.
This two-use contract is opt-in. The state of one row alone is not an intent,
authorization or incident label. Older calls never inherit observations here.
"""
from typing import NamedTuple

from phase_consumer_dependency import BOTH, NEED, Link, Snapshot, dependency
from phase_request_arrival import Call
from phase_request_handler_history import CATALOG
from phase_request_history import key
from phase_request_two_lines import ALL, GAP
from phase_resource_cause import CapacityEvidence


REVISE, FILL = 1, 2


class Scope(NamedTuple):
    session: str
    task: str
    attempt: str
    resource: str
    version: int
    recipient: str
    future: str
    generation: int


class Reserve(NamedTuple):
    slot: str
    receipt: str
    occupied: bool


class Owner(NamedTuple):
    session: str
    resource: str
    version: int
    recipient: str
    generation: int
    sampled: int
    received: int
    complete: bool
    rows: tuple


class Assignment(NamedTuple):
    scope: Scope
    call: Call
    receipt: str
    issued: int
    received: int


class Waiting(NamedTuple):
    scope: Scope
    call: Call
    slot: str
    observed: Snapshot


class Evidence(NamedTuple):
    owner: Owner
    assignment: Assignment
    waiting: Waiting


class Answer(NamedTuple):
    original: tuple
    use: int
    phases: int


def _integer(x):
    return type(x) is int and x>=0


def _scope(s):
    return (type(s) is Scope and _integer(s.version) and _integer(s.generation)
            and all(key(x) for x in (s.session,s.task,s.attempt,s.resource,s.recipient,s.future)))


def _call(q):
    return (type(q) is Call and key(q.token) and key(q.before)
            and type(q.method) is str and q.method=='GET'
            and type(q.kind) is int and q.kind==CATALOG and _integer(q.service))


def identify(scope, call, at, batch):
    """Return possible uses. A missing row is not a vacant row.

    A pair of independently observed joins is required. The issuer names a
    reservation receipt, not a row. The consumer sees a row, not a receipt.
    The authenticated owner snapshot is the only bridge between them.
    """
    if not (_scope(scope) and _call(call) and _integer(at)
            and type(batch) is tuple and len(batch)==1 and type(batch[0]) is Evidence):
        return BOTH
    o,a,w = batch[0]
    if not (type(o) is Owner and type(a) is Assignment and type(w) is Waiting
            and _scope(a.scope) and _scope(w.scope) and scope==a.scope==w.scope
            and _call(a.call) and _call(w.call) and a.call==call==w.call
            and key(a.receipt) and key(w.slot) and type(w.observed) is Snapshot
            and o.complete is True and type(o.rows) is tuple and len(o.rows)==2
            and _integer(o.generation) and _integer(o.version)
            and all(key(x) for x in (o.session,o.resource,o.recipient))
            and (o.session,o.resource,o.version,o.recipient,o.generation)==
                (scope.session,scope.resource,scope.version,scope.recipient,scope.generation)
            and all(_integer(x) for x in (a.issued,a.received,o.sampled,o.received))
            and a.issued <= a.received < at <= a.issued+GAP
            and a.issued <= o.sampled <= o.received < at):
        return BOTH
    link = Link(scope.recipient,scope.task,scope.resource,scope.version,scope.future)
    if (dependency(link,at,(w.observed,)) != NEED
            or w.observed.sampled < a.issued):
        return BOTH
    for row in o.rows:
        if not (type(row) is Reserve and key(row.slot) and key(row.receipt)
                and type(row.occupied) is bool):
            return BOTH
    x,y = o.rows
    if (x.receipt==y.receipt or x.slot==y.slot or x.occupied==y.occupied):
        return BOTH
    for row in o.rows:
        if row.slot==w.slot and row.receipt==a.receipt:
            return REVISE if row.occupied else FILL
    return BOTH


def combine(original, use, *, require_revision=False):
    """Optional one-way guard on an otherwise single routine answer.

    It cannot identify an incident. The caller must explicitly establish a
    contract that routine recognition depends on evidence of a revision.
    In its absence all three phase masks are returned unchanged.
    """
    if type(use) is not int or use not in (REVISE,FILL,BOTH):
        use = BOTH
    mask = original.possible
    if require_revision is True and mask==1 and use!=REVISE:
        mask = ALL
    return Answer(original,use,mask)


class ConsumerEstimate(CapacityEvidence):
    """Same serial estimate/close protocol. Phase computation precedes use lookup."""

    def observe(self, at, call, receipts=(), *, scope=None, evidence=(),
                require_revision=False, **kwargs):
        original = super().estimate(at,call,receipts,**kwargs)
        use = BOTH if self.broken else identify(scope,call,at,evidence)
        return combine(original,use,require_revision=require_revision)
