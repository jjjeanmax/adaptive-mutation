"""Source of one selected input in a trusted, serialized, local executor.

Both input holders must be registered by their actual producers. Object
identity has no meaning across process boundaries or after serialization.
A source mismatch by itself is compatible with ordinary work.
"""
from typing import NamedTuple

from phase_request_history import ALL, LIMIT
from phase_request_once import Work, valid


class Origin(NamedTuple):
    source: str = 'unknown'
    agreement: str = 'unknown'
    phases: int = ALL


class Bound(NamedTuple):
    # The caller binds the very tuple that was observed, without reselecting.
    inputs: tuple
    origin: Origin


class Supplied(NamedTuple):
    work: Work
    holder: object


def _matches(item, work):
    return (type(item) is Supplied and valid(item.work)
            and item.work == work and item.holder is not None)


class ArgumentSlot:
    """One slot per invocation, owned and closed at the point of use.

    Inputs are two *distinct immutable holders*, even for equal numbers.
    The value of the parameter and the task label are never inspected.
    The prescription only affects agreement with the observed source.
    """

    def __init__(self, work, ordered, order, prior, prescription):
        self._active = (valid(work) and type(ordered) is int and ordered >= 0
                        and _matches(order, work) and _matches(prior, work)
                        and order.holder is not prior.holder)
        self._work = work
        self._ordered = ordered
        self._order = order
        self._prior = prior
        self._prescription = prescription

    def close(self):
        self._active = False

    def take(self, work, inputs, now):
        """Return the original immutable input tuple or no binding.

        On loss, expiry or reuse callers continue their ordinary operation
        without any confirmation of provenance.
        """
        active = self._active
        self.close()
        if (not active or not valid(work) or work != self._work
                or type(inputs) is not tuple or not inputs
                or type(now) is not int or not self._ordered <= now < self._ordered + LIMIT):
            return Bound((), Origin())
        if inputs[0] is self._order.holder:
            source = 'order'
        elif inputs[0] is self._prior.holder:
            source = 'prior'
        else:
            return Bound((), Origin())
        target = self._prescription
        agreement = 'unknown'
        if type(target) is str and target in ('order', 'prior'):
            agreement = 'match' if source == target else 'deviation'
        return Bound(inputs, Origin(source, agreement))
