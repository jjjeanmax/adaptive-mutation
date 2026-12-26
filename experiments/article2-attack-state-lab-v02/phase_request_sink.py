"""An ordinary-use alternative from the resolved sink of this invocation.

The adapter must bind the observed statement and actual owner record to a
single trusted invocation, never an externally asserted tag. No authority,
evidence of completion or assertion about intent is conveyed.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_once import Work, valid


class Operation(NamedTuple):
    work: Work
    method: str


class Commission(NamedTuple):
    operation: Operation
    sink: str
    received: int
    expires: int


class Sink(NamedTuple):
    operation: Operation
    name: str
    observed: int


class Assessment(NamedTuple):
    masks: tuple
    relation: str


def _operation(op):
    return type(op) is Operation and valid(op.work) and op.method=='POST'


def _relation(op,opened,plan,event,now,trusted):
    if (trusted is not True or not _operation(op) or type(plan) is not Commission
            or type(event) is not Sink or not _operation(plan.operation)
            or not _operation(event.operation) or plan.operation!=op or event.operation!=op
            or not key(plan.sink) or not key(event.name)):
        return 'unbound'
    if (any(type(t) is not int for t in (opened,plan.received,plan.expires,event.observed,now))
            or not 0<=plan.received<opened<event.observed<now<min(plan.expires,opened+LIMIT)):
        return 'late'
    return 'match' if event.name==plan.sink else 'conflict'


def estimate(masks,op,opened,plan,event,now,*,trusted=False):
    """Only add a routine possibility. Missing/conflicting evidence never narrows."""
    if type(masks) is not tuple or not masks:
        return Assessment((ALL,),'invalid')
    clean = tuple(v if type(v) is int and 1<=v<=ALL else ALL for v in masks)
    relation = _relation(op,opened,plan,event,now,trusted)
    if relation=='match':
        return Assessment(tuple(v|1 for v in clean),relation)
    return Assessment(clean,relation)
