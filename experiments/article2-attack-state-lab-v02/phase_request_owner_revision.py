"""Passive use of a scoped estimate at an owner's transaction boundary.

The caller supplies a trusted, current owner snapshot under the same lock
as its single consumption. A delivery notification is not a snapshot.
The owner must advance generation on every change (including restoration)
and never reuse a generation during the lifetime of a task. This checks
continuity only. It cannot grant access or establish a task's intent.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_once import Work, Receipt, valid


class Grant(NamedTuple):
    work: Work
    target: str
    generation: int
    present: bool


class Selection(NamedTuple):
    current: bool
    phases: int
    reason: str


def _valid(row):
    return (type(row) is Grant and valid(row.work) and key(row.target)
            and type(row.generation) is int and row.generation>0
            and type(row.present) is bool)


def select(expected,opened,receipt,initial,current,sampled,*,trusted=False):
    """Compare the original and the current owner record at use, fail to ALL."""
    if (trusted is not True or not valid(expected) or type(receipt) is not Receipt
            or not valid(receipt.work) or receipt.work!=expected
            or type(opened) is not int or opened<0 or type(receipt.opened) is not int
            or receipt.opened!=opened or type(receipt.phases) is not int
            or not 1<=receipt.phases<=ALL or not _valid(initial)
            or initial.work!=expected or not initial.present):
        return Selection(False,ALL,'unbound')
    if (type(receipt.issued) is not int or type(sampled) is not int
            or not opened<receipt.issued<sampled<opened+LIMIT):
        return Selection(False,ALL,'outside')
    if not _valid(current) or current.work!=expected:
        return Selection(False,ALL,'unobserved')
    if not current.present:
        return Selection(False,ALL,'revoked')
    if current.target!=initial.target:
        return Selection(False,ALL,'different')
    if current.generation!=initial.generation:
        return Selection(False,ALL,'changed')
    return Selection(True,receipt.phases,'current')
