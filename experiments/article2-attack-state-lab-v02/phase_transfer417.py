"""Passive two-boundary assignment with an indivisible refund.

The dispatcher must supply ONE serializable, closed set of accepted work,
stable accounts and non-recycled keys. A cancelled item refunds its original
account. There are exactly two accounts. The counters give the outstanding
amount on the first, not the available pool. Completeness, transaction
integrity, immutable receiver code and custody are external assumptions.
No phase, motive or authority is inferred from a missing or completed job.
"""
from typing import NamedTuple

ALL = 63
EITHER = 3
MAX_AMOUNT = 65536


class Scope(NamedTuple):
    session: int
    revision: int
    old: int
    new: int
    incumbent: int
    peer: int
    resource: int


class Part(NamedTuple):
    item: int
    size: int
    accounts: int  # 1 = first, 2 = second, 3 = either


class Batch(NamedTuple):
    scope: Scope
    initial: tuple[Part, ...]
    returned: int
    added: tuple[Part, ...]  # other parts, not the target
    target: Part
    requested: int  # one account, no phase information


class Receipt(NamedTuple):
    scope: Scope
    remaining: int | None
    continuation: int  # worker handling A, or zero when absent
    taken: bool        # B was accepted on the incumbent
    complete: bool
    direct: int | None = None  # optional separate confirmation for B


class Estimate(NamedTuple):
    continuation: int | None
    taken: bool | None
    accounts: int
    possible: int    # unrestricted use; zero means no task B
    conditional: int  # sensitivity only: assumes use follows debit
    automatic_defender_action_authorized: bool = False


UNKNOWN = Estimate(None, None, EITHER, ALL, ALL)


def _pos(x):
    return type(x) is int and 0 < x < 2**63


def _valid(s):
    return (type(s) is Scope and all(map(_pos, s)) and s.old != s.new
            and s.incumbent != s.peer)


def _sums(entries, bits=1):
    for part in entries:
        low = bits << part.size if part.accounts & 1 else 0
        high = bits if part.accounts & 2 else 0
        bits = low | high
    return bits


def _contains(bits, n):
    return 0 <= n < bits.bit_length() and bool((bits >> n) & 1)


class Transfer:
    """Prepare before, or after, acceptance. One attempt per instance.

    Bit p denotes a possible subtotal on account one for the original
    items still outstanding after refund. Conditioning on the first
    observation is done before merging the later parts into this set.
    No choices about the target are made on behalf of the application.
    """
    __slots__ = ('_scope', '_sums', '_target', '_requested', '_used', '_limit')

    def __init__(self, batch, first):
        if (type(batch) is not Batch or not _valid(batch.scope)
                or type(batch.initial) is not tuple or type(batch.added) is not tuple
                or not _pos(batch.returned) or type(batch.requested) is not int
                or batch.requested not in (1, 2)):
            raise ValueError('invalid edition or requested account')
        parts = batch.initial + batch.added + (batch.target,)
        if (not 2 <= len(parts) <= 128 or
                not all(type(p) is Part and _pos(p.item) and _pos(p.size)
                        and type(p.accounts) is int and 1 <= p.accounts <= EITHER
                        for p in parts) or len({p.item for p in parts}) != len(parts)
                or sum(p.size for p in parts) > MAX_AMOUNT
                or batch.target.item != batch.scope.new):
            raise ValueError('incomplete or duplicate assignment')
        old = {p.item:p for p in batch.initial}
        if batch.returned not in old:
            raise ValueError('unbound refund')
        if first is not None and (type(first) is not int or
                                  not 0 <= first <= sum(p.size for p in batch.initial)):
            raise ValueError('invalid initial balance')
        refund = old.pop(batch.returned)
        keep = _sums(old.values())
        if first is not None:
            allowed = 0
            if refund.accounts & 1 and first >= refund.size:
                allowed |= 1 << (first-refund.size)
            if refund.accounts & 2:
                allowed |= 1 << first
            keep &= allowed
        if not keep:
            raise ValueError('inconsistent initial evidence')
        self._scope = batch.scope
        self._sums = _sums(batch.added, keep)
        self._target = batch.target
        self._requested = batch.requested
        self._limit = sum(p.size for p in parts)-refund.size
        self._used = False

    def receive(self, receipt, mechanism):
        if self._used:
            return UNKNOWN
        self._used = True
        if (type(receipt) is not Receipt or not _valid(receipt.scope)
                or receipt.scope != self._scope or receipt.complete is not True
                or type(receipt.continuation) is not int or type(receipt.taken) is not bool
                or receipt.continuation not in (0,self._scope.incumbent,self._scope.peer)
                or type(mechanism) is not int or not 1 <= mechanism <= ALL):
            return UNKNOWN
        n = receipt.remaining
        if n is not None and (type(n) is not int or not 0 <= n <= self._limit):
            return UNKNOWN
        if not receipt.taken:
            if receipt.direct is not None or (n is not None and not _contains(self._sums,n)):
                return UNKNOWN
            return Estimate(receipt.continuation, False, 0, 0, 0)
        allowed = self._target.accounts
        if n is not None:
            allowed &= (int(_contains(self._sums,n-self._target.size))
                        | (int(_contains(self._sums,n)) << 1))
        if receipt.direct is not None:
            if type(receipt.direct) is not int or receipt.direct not in (1,2):
                return UNKNOWN
            allowed &= receipt.direct
        if not allowed:
            return UNKNOWN
        match = int(bool(allowed & self._requested))
        alternative = mechanism if allowed & (EITHER ^ self._requested) else 0
        return Estimate(receipt.continuation, True, allowed, mechanism | 1,
                        match | alternative)
