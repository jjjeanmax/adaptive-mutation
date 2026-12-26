"""Passive diagnostic at the actual owner of a single work item.

The owner serializes read-once and completion locally. An estimate is not
authority for an action. No completion message from the observer is needed.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key


class Work(NamedTuple):
    session: str
    task: str
    version: int
    request: str
    service: int
    resource: int


class Receipt(NamedTuple):
    work: Work
    opened: int
    issued: int
    phases: int


class Reading(NamedTuple):
    phases: int = ALL
    reason: str = 'missing'


def valid(work):
    return (type(work) is Work and key(work.session) and key(work.task)
            and key(work.request) and type(work.version) is int and work.version>0
            and type(work.service) is int and work.service>=0
            and type(work.resource) is int and work.resource>=0)


class AtUse:
    """One local invocation. A late observation can never reopen a closed slot."""

    def __init__(self, work, opened, *, margin=0):
        if (not valid(work) or type(opened) is not int or opened<0
                or type(margin) is not int or margin<0):
            raise ValueError('invalid registration')
        self.work = work
        self.opened = opened
        self.margin = margin
        self._closed = False

    def close(self):
        self._closed = True

    def sample(self, receipt, ready, received):
        if self._closed:
            return Reading(ALL,'closed')
        self.close()
        if receipt is None:
            return Reading()
        if (type(receipt) is not Receipt or not valid(receipt.work)
                or receipt.work!=self.work or type(receipt.opened) is not int
                or receipt.opened!=self.opened or type(receipt.issued) is not int
                or type(receipt.phases) is not int or not 1<=receipt.phases<=ALL):
            return Reading(ALL,'unbound')
        eps = 2*self.margin
        if (type(ready) is not int or type(received) is not int
                or self.opened+eps>=receipt.issued or receipt.issued+eps>=ready
                or ready>received or received+eps>=self.opened+LIMIT):
            return Reading(ALL,'outside')
        return Reading(receipt.phases,'sampled')
