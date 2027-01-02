"""One physical lookup, multiple logical consumers. No I/O or role input.

Compute a mask per pending demand. Matched delivery is a single-use event
on the receiver's current object, independently of who caused the lookup.
The runtime must bind a demand to a particular history and enforce the
receiver boundary. A result copied elsewhere is outside this guarantee.
"""
from functools import reduce
from operator import or_

from phase_scope467 import ALPHABET, _check_code


class Reservation:
    __slots__ = ('lane', 'op', 'mask', 'after', 'done')

    def __init__(self, lane, op):
        if lane.busy is not None or lane.closed or type(op) is not str or op not in ALPHABET:
            raise ValueError('invalid demand or unavailable consumer')
        self.lane, self.op, self.done = lane, op, False
        self.mask, self.after = lane.machine.rows[lane.state][op]
        lane.busy = self

    def live(self):
        return not self.done and self.lane.busy is self and not self.lane.closed

    def settle(self, applied, code=None):
        """A cancellation is not a request with an unknown return code."""
        if not self.live() or type(applied) is not bool or not applied and code is not None:
            raise ValueError('stale or invalid settlement')
        if applied:
            _check_code(code)
            self.lane.state = self.after.get(code, 0)
        self.done = True
        self.lane.busy = None


class Consumer:
    __slots__ = ('machine', 'state', 'busy', 'closed')

    def __init__(self, machine, state=0):
        if type(state) is not int or state not in machine.all:
            raise ValueError('invalid state')
        self.machine, self.state = machine, state
        self.busy, self.closed = None, False

    def reserve(self, op):
        return Reservation(self, op)

    def retire(self):
        if self.busy is not None or self.closed:
            raise ValueError('unsettled demand or duplicate retirement')
        self.closed = True


class SharedLookup:
    """Single-threaded owner of one physical result and its subscribers.

    A route can change while a result is in flight. Predictions for the
    logical consumers are ready up front. A scalar phase needs the actual
    consumer. An incomplete route yields the union, never the first waiter.
    """
    def __init__(self, *demands):
        if (not demands or len(set(demands)) != len(demands) or
                any(not isinstance(d, Reservation) or not d.live() or
                    d.op != demands[0].op or d.lane.machine is not demands[0].lane.machine
                    for d in demands)):
            raise ValueError('incompatible subscribers')
        self.answers = {d:d.mask for d in demands}

    def choose(self, receiver=None):
        if receiver is None:
            masks = [m for d,m in self.answers.items() if d.live()]
            return reduce(or_, masks) if masks else 63
        if receiver not in self.answers or not receiver.live():
            raise ValueError('stale or foreign recipient')
        return self.answers[receiver]

    def deliver(self, receiver, code=None):
        mask = self.choose(receiver)
        if receiver is None:
            raise ValueError('delivery requires the consumer')
        receiver.settle(True,code)
        return mask

    def cancel(self, receiver):
        if receiver not in self.answers:
            raise ValueError('foreign cancellation')
        receiver.settle(False)
