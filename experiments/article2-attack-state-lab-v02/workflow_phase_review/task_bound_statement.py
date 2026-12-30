"""Passive, conditional observation of a single-threaded, closed two-command service.

Positive business or incident association is supplied by the intake service.
No inference of malicious intent or autonomy from an SQL command. No action.
Only the owner of the synchronous non-reentrant dispatcher may enter or
invalidate an invocation. No asynchronous/reentrant dispatch, caller-set
tags, cross-thread transfer or inherited Context is trusted.
"""
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass
from threading import current_thread

from .evaluate import names
from .relation import PHASES


@dataclass(frozen=True, eq=False)
class Accepted:
    """Identity of a single dequeue, even if the worker and fields repeat."""
    queue: str
    generation: int


@dataclass(frozen=True)
class Evidence:
    accepted: Accepted
    order: str | None
    case: str | None


class ActiveCommand:
    """One local synchronous owner and registered opaque statement handles.

    The service creates wrappers with stable object identity, and guarantees
    that they represent only SELECT from the private index or INSERT into
    the private sink with no RETURNING clause. The decoder inspects the
    live handle. The same shape on a different handle conveys no meaning.
    """
    def __init__(self, queue, inspect):
        if not names([queue]):
            raise ValueError('queue')
        self.owner = current_thread()
        self.queue = queue
        self.inspect = inspect
        self.scope = ContextVar('accepted_command', default=None)
        self.last = -1
        self.active = None

    @contextmanager
    def dispatch(self, item, command, catalog):
        if (self.owner is not current_thread() or self.active is not None or self.scope.get() is not None
                or type(item) is not Accepted or item.queue != self.queue
                or type(item.generation) is not int or item.generation <= self.last
                or type(catalog) is not tuple or len(catalog) != 2
                or any(c is None for c in catalog) or catalog[0] is catalog[1]
                or not any(command is c for c in catalog)):
            raise ValueError('unregistered, nested or replayed invocation')
        self.last = item.generation
        self.active = (item, command)
        token = self.scope.set(self.active)
        try:
            yield
        finally:
            self.active = None
            self.scope.reset(token)

    def withdraw(self):
        if self.owner is not current_thread():
            raise ValueError('dispatcher thread only')
        self.active = None

    def observe(self, actual, evidence):
        """Alternatives: positive context only, mechanism only, both.

        A missing/invalid binding deliberately keeps q0. Only within the
        closed catalog can the operation by itself constrain other classes.
        A response ceases to apply as soon as the dispatch ends.
        """
        state = self.scope.get()
        unknown = (PHASES,) * 3
        if (self.owner is not current_thread() or state is None
                or state is not self.active or actual is not state[1]):
            return unknown
        try:
            readonly, columns = self.inspect(actual)
        except (ValueError, RuntimeError, TypeError):
            return unknown
        if (state is not self.active or type(columns) is not int
                or type(readonly) is not bool):
            return unknown
        if readonly and columns == 1:
            phase = 'q3'
        elif not readonly and columns == 0:
            phase = 'q5'
        else:
            return unknown
        op = ('q0', phase)
        if type(evidence) is not Evidence or evidence.accepted is not state[0]:
            return PHASES, op, op
        if evidence.case is None and names([evidence.order]):
            return ('q0',), op, ('q0',)
        if evidence.order is None and names([evidence.case]):
            return ('q3', 'q5'), op, (phase,)
        return PHASES, op, op
