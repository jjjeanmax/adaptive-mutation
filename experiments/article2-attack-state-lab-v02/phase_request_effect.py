"""Passive evidence of a committed effect preceding a second request.

A destination is an accumulator in a two-slot receiver. This is not a
claim of attack intent. The caller must attest the complete state, the
database constraint and a non-reusable attempt. Use under the receiver's
write lock. Clocks are integer nanoseconds in the same monotonic domain.
"""
from typing import NamedTuple
from phase_request_history import ALL, LIMIT, key
from phase_request_once import Work, valid


class Effect(NamedTuple):
    source: Work
    attempt: str
    once: bool
    left: int
    right: int


class Witness(NamedTuple):
    effect: Effect
    observed: int
    received: int


class Outcome(NamedTuple):
    # Bits 1 and 2 identify possible next accumulators, not phases.
    slots: int = 3
    phases: int = ALL
    committed_first: bool = False


def _positive(i):
    return type(i) is int and i>0


def _valid(state):
    return (type(state) is Effect and valid(state.source) and key(state.attempt)
            and type(state.once) is bool
            and all(type(n) is int and n>=0 for n in state[-2:]))


class Continuation:
    """The stream owner binds actual requests and a fresh computation.

    Provisional output may only describe the state seen so far. The
    receiver must reconfirm the exact state and attempt just before use.
    A late message cannot retroactively qualify an earlier decision.
    """
    __slots__ = ('_binding','_closed')

    def __init__(self, source, attempt, returned, amount, *, verified=False):
        self._closed = False
        self._binding = None
        if (verified is True and valid(source) and key(attempt)
                and type(returned) is int and returned>=0 and _positive(amount)):
            self._binding = (source,attempt,returned,amount)

    def _infer(self, proof, at):
        if (self._binding is None or type(proof) is not Witness or not _valid(proof.effect)
                or any(type(t) is not int for t in (at,proof.observed,proof.received))):
            return Outcome()
        w,k,start,value = self._binding
        state = proof.effect
        if (state[:2]!=(w,k) or not start<=proof.observed<=proof.received<at<start+LIMIT
                or state[-2:] not in ((value,0),(0,value))):
            return Outcome()
        allowed = (2 if state.left else 1) if state.once else 3
        return Outcome(allowed,ALL,True)

    def preview(self, proof, at, *, trusted=False):
        if self._closed or trusted is not True:
            return Outcome()
        return self._infer(proof,at)

    def consume(self, proof, at, second, current, mask, *, locked=False, trusted=False):
        if self._closed:
            return Outcome()
        self._closed = True
        early = self._infer(proof,at)
        if (not early.committed_first or trusted is not True or locked is not True
                or not valid(second) or not _valid(current) or current!=proof.effect
                or current.source[:3]!=second[:3] or current.source.request==second.request
                or type(mask) is not int or not 1<=mask<=ALL):
            return Outcome()
        # The same effect can be legitimate. Widen only a crossing hypothesis,
        # never narrow a phase set on the strength of the accumulator alone.
        return Outcome(early.slots,mask|1 if mask&16 else mask,True)
