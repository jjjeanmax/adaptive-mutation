"""Passive evidence about information and use in a bounded linear recipient.

An authenticated adapter supplies immutable tuples for one task, atomically
snapshotted on a common monotonic clock. The five input fields are unrestricted
integers with no other known constraints. The last three result slots contain
two posted weighted totals and the current request. No action is authorised.
"""
from functools import lru_cache
from typing import NamedTuple

ALL = 63
SUMMARY = (1, 1, 1, 1, 1)
CATEGORIES = (1, 8, 32)
MAX_AGE = 250_000_000


class Observation(NamedTuple):
    key: tuple  # session, task, attempt, operation, object, version, recipient
    created: int
    received: int
    end: int
    data: tuple


class Answer(NamedTuple):
    before: int | None = None
    after: int | None = None
    used: int | None = None
    agreement: int = 0  # +1 within, -1 outside, 0 unknown
    compatible: int = ALL
    until: int = 0


EMPTY = Answer()


def _ints(data, size, low, high):
    return (type(data) is tuple and len(data)==size
            and all(type(i) is int and low<=i<=high for i in data))


def _valid(doc, key, cut):
    return (type(doc) is Observation and _ints(doc.key,7,1,2**63-1)
            and doc.key==key and type(doc.data) is tuple
            and all(type(i) is int for i in doc[1:4])
            and 0<=doc.created<=doc.received<cut<doc.end)


@lru_cache(maxsize=2048)
def _known(rows):
    # Fraction-free elimination. Allowed multipliers are nonzero rationals.
    work = list(rows)
    pivot = 0
    for j in range(5):
        row = next((i for i in range(pivot,len(work)) if work[i][j]),None)
        if row is None:
            continue
        work[pivot],work[row] = work[row],work[pivot]
        basis = work[pivot]
        for i,v in enumerate(work):
            if i!=pivot and v[j]:
                work[i] = tuple(basis[j]*x-v[j]*y for x,y in zip(v,basis))
        pivot += 1
    mask = 0
    for row in work:
        support = sum(1<<j for j,x in enumerate(row) if x)
        if support.bit_count()==1:
            mask |= support
    return mask


def _fields(approval, key, cut):
    if not _valid(approval,key,cut) or not _ints(approval.data,2,0,4):
        return None
    desc,measurement = approval.data
    if desc>=2 or measurement<2:
        return None
    return (1<<desc)|(1<<measurement)


def _possibilities(mask,permitted):
    value = 0
    if mask & permitted:
        value |= CATEGORIES[0]
    if mask & ~permitted & 3:
        value |= CATEGORIES[1]
    if mask & ~permitted & 28:
        value |= CATEGORIES[2]
    return value or ALL


def estimate(key,start,cut,totals,inputs,owner,*,copy=None,agree=False,possible=False,
             teaching=False):
    """Only the explicit teaching contract interprets a single-field use.

    possible=True compares against all *recoverable* individual values,
    ignoring which one is actually consumed. Absence of a document never
    proves a deviation. With the default settings no attack label is inferred.
    """
    if (not _ints(key,7,1,2**63-1) or type(start) is not int or type(cut) is not int
            or not 0<=start<cut<start+MAX_AGE or type(agree) is not bool
            or type(possible) is not bool or type(teaching) is not bool
            or not _valid(totals,key,cut) or len(totals.data)!=2
            or not all(_ints(row,5,1,16) for row in totals.data)):
        return EMPTY
    before = _known(totals.data)
    rows = totals.data+(SUMMARY,)
    after = _known(rows)
    limit = min(start+MAX_AGE,totals.end)
    used = None
    if not possible:
        if not _valid(inputs,key,cut) or not _ints(inputs.data,3,-16,16):
            return Answer(before,after)
        limit = min(limit,inputs.end)
        used = sum(1<<j for j,col in enumerate(zip(*rows))
                   if sum(x*y for x,y in zip(col,inputs.data)))
    grant = _fields(owner,key,cut)
    if grant is None or (agree and _fields(copy,key,cut)!=grant):
        return Answer(before,after,used)
    limit = min(limit,owner.end,copy.end if agree else owner.end)
    if possible:
        return Answer(before,after,None,0,_possibilities(after,grant) if teaching else ALL,limit)
    if used.bit_count()!=1:
        return Answer(before,after,used)
    return Answer(before,after,used,1 if used&grant else -1,
                  _possibilities(used,grant) if teaching else ALL,limit)


def at_use(answer, key, start, cut, emitted, received, now, prior, present, *,
           teaching=False):
    """Recheck the three actual bound records at consumption. No history update."""
    if (type(answer) is not Answer or not _ints(key,7,1,2**63-1)
            or not _ints((start,cut,emitted,received,now,answer.until),6,0,2**63-1)
            or not start<cut<emitted<received<now<answer.until
            or type(prior) is not tuple or type(present) is not tuple
            or len(prior)!=3 or len(present)!=3 or prior!=present
            or type(teaching) is not bool):
        return EMPTY
    # Recompute to bind the supplied value to the adapter's immutable snapshot.
    current = estimate(key,start,cut,*present,teaching=teaching)
    return current if current==answer else EMPTY
