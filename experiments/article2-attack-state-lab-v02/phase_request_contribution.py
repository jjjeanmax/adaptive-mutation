"""Passive evidence at a local integer aggregate, scoped to one current call.

This experiment covers only sums of one of two bounded values per row,
eight rows, and a branch independent of the values. It cannot infer the
destination of a later action, authority, or membership in an incident.
The routine singleton is a laboratory hypothesis, never an action.
"""
from typing import NamedTuple
from phase_request_history import ALL, key
from phase_request_once import Work, valid
from phase_request_owner_revision import Grant, select

WIDTH = 16
BASE = 9
SCALE = BASE**WIDTH
MAX_VALUE = 500
MAX_TOTAL = 8*MAX_VALUE
assert (MAX_TOTAL+1)*SCALE < 2**63


def encode(values):
    if (type(values) is not tuple or len(values)!=WIDTH
            or any(type(v) is not int or not 0<=v<=MAX_VALUE for v in values)):
        raise ValueError('unsupported local aggregate')
    return tuple(v*SCALE+BASE**i for i,v in enumerate(values))


def _shape(counts):
    return (type(counts) is tuple and len(counts)==WIDTH
            and all(type(x) is int and x in (0,1) for x in counts)
            and all(a+b==1 for a,b in zip(counts[::2],counts[1::2])))


def decode(packed):
    if type(packed) is not int or not 0<=packed<(MAX_TOTAL+1)*SCALE:
        return None
    value,trail = divmod(packed,SCALE)
    counts = []
    for _ in range(WIDTH):
        trail,d = divmod(trail,BASE)
        counts.append(d)
    row = tuple(counts)
    return (value,row) if _shape(row) else None


class Evidence(NamedTuple):
    work: Work
    target: str
    observed: int
    packed: int
    counts: tuple
    local: bool


class Mandate(NamedTuple):
    owner: Grant
    observed: int
    counts: tuple


class Finding(NamedTuple):
    agreement: bool | None = None
    phases: int = ALL
    trial: int = ALL


def assess(expected,opened,receipt,mandate,current,record,values,cut,*,trusted=False):
    """Called under the owner lock before writing the immutable result.

    Caller attests two register bindings and the local execution boundary.
    A synchronized error in the registers can survive this check.
    """
    if trusted is not True or type(mandate) is not Mandate or type(record) is not Evidence:
        return Finding()
    selection = select(expected,opened,receipt,mandate.owner,current,cut,trusted=True)
    if (not selection.current or not valid(record.work) or record.work!=expected
            or not key(record.target) or record.target!=current.target or record.local is not True
            or type(record.observed) is not int or type(mandate.observed) is not int
            or not 0<=mandate.observed<opened or not receipt.issued<record.observed<cut
            or not _shape(mandate.counts) or not _shape(record.counts)):
        return Finding()
    result = decode(record.packed)
    if result is None or result[1]!=record.counts:
        return Finding()
    try:
        fields = encode(values)
    except ValueError:
        return Finding()
    if sum(x for x,used in zip(fields,record.counts) if used)!=record.packed:
        return Finding()
    agreed = mandate.counts==record.counts
    # Keep the ordinary alternative. Matching an assignment does not establish intent.
    alternatives = selection.phases | 1
    return Finding(agreed,alternatives,1 if agreed else alternatives)
