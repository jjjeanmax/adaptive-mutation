"""Passive experiment with two concurrent consumers in one trusted event loop.

Only local, pure, explicitly enrolled transforms on fabricated bit vectors are
in scope. A unique mechanism is NOT evidence of the purpose of the task.
Requires direct CPython task waits and all child launches through spawn().
Never use an incomplete process tree as a signal of completion.
"""
import asyncio
from dataclasses import dataclass, field
from time import perf_counter_ns

from phase_request_channel import column
from phase_request_waiter import _direct

ALL = 63
# Observable influences in six small local calculations. Each operation can
# be legitimate. 0 is an ordinary check. Bits 1-5 name mechanisms only.
SIGNATURES = {
    frozenset((0,1,2)): 1,
    frozenset((0,1)): 2,
    frozenset((2,3)): 4,
    frozenset((1,4)): 8,
    frozenset((0,5)): 16,
    frozenset((4,5,6,7)): 32,
}


def sensitivity(transform, anchor):
    """Finite differences on a public fixed input, not the current record."""
    if type(anchor) is not int or anchor not in (0,1):
        raise ValueError('binary probes only')
    row = (anchor,)*10
    base = transform(row)
    active = frozenset(i for i in range(len(row))
                       if transform(row[:i]+(1-anchor,)+row[i+1:]) != base)
    return SIGNATURES.get(active, ALL)


def evidence(first, second):
    if any(type(x) is not int or not 1<=x<=ALL for x in (first,second)):
        raise ValueError('bad evidence')
    # Changing support between anchors cannot justify a singleton decision.
    mechanism = first if first==second else ALL
    return mechanism, mechanism | 1


@dataclass(eq=False)
class Group:
    owner: object
    members: set = field(default_factory=set)
    closed_ns: int | None = None
    invalid: bool = False
    root_ns: int | None = None


class Enrolment:
    """Generation is an object distinct from a reusable worker position."""

    def __init__(self, kernel):
        self.kernel = kernel
        self.loop = asyncio.get_running_loop()
        self.groups = {}
        self.slots = {}
        self.states = {}
        self.pending = {}
        self.busy = set()

    def register(self, slot, task):
        if (asyncio.get_running_loop() is not self.loop or type(task) is not asyncio.Task
                or task.get_loop() is not self.loop or task.done() or task.cancelling()
                or slot in self.slots or task in self.groups):
            raise ValueError('fresh task and idle position required')
        token = Group(task)
        self.states[token] = self.kernel.initial
        self.slots[slot] = token
        self._attach(token,task)
        return token

    def _attach(self, token, task):
        self.groups[task] = token
        token.members.add(task)
        task.add_done_callback(self._finish)

    def spawn(self, function, *args):
        token = self._current()
        child = self.loop.create_task(function(*args))
        self._attach(token,child)
        return child

    def _current(self):
        task = asyncio.current_task()
        token = self.groups.get(task)
        if token is None or token.invalid or task.cancelling():
            raise ValueError('not a registered running task')
        return token

    def _finish(self, task):
        token = self.groups.pop(task)
        token.members.remove(task)
        if task.cancelled() or task.exception() is not None:
            token.invalid = True
        if task is token.owner:
            token.root_ns = perf_counter_ns()
        if not token.members:
            if token in self.busy:
                token.invalid = True
            if not token.invalid:
                token.closed_ns = perf_counter_ns()

    def retire(self, slot, token):
        if (self.slots.get(slot) is not token or token.members or token in self.busy
                or token.invalid or token.closed_ns is None):
            raise ValueError('cannot retire live, unresolved or stale generation')
        del self.slots[slot]
        del self.states[token]

    def publish(self, method, op):
        token = self._current()
        if token in self.busy:
            raise ValueError('serial consumer required')
        col = column(method,op)
        plain, mask, _ = self.kernel.predict(self.states[token],col)
        reply = self.loop.create_future()
        self.busy.add(token)
        self.pending[reply] = (asyncio.current_task(),token,col,plain,mask)
        return reply, plain, mask

    def inspect(self, reply, method, op):
        record = self.pending.get(reply)
        if not record or asyncio.get_running_loop() is not self.loop:
            raise ValueError('unknown result channel')
        task, token, col, plain, mask = record
        if (token.invalid or self.groups.get(task) is not token or
                col!=column(method,op) or not _direct(task,reply)):
            raise ValueError('missing direct recipient or changed operation')
        return token, plain, mask

    def deliver(self, reply, method, op, result):
        self.inspect(reply,method,op)
        reply.set_result(result)

    def acknowledge(self, reply, code):
        token = self._current()
        item = self.pending.get(reply)
        if (not item or item[0] is not asyncio.current_task() or item[1] is not token
                or not reply.done() or reply.cancelled() or reply.exception() is not None):
            raise ValueError('actual recipient must confirm completion')
        self.states[token] = self.kernel.advance(self.states[token],item[2],code)
        del self.pending[reply]
        self.busy.remove(token)
