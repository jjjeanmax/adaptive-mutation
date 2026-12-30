"""Passive per-job phase estimates at a shared local executor (CPython 3.12).

One trusted event loop. The supervisor enrolls a fresh Task for each job.
The only permitted return path is an exclusive direct await on a fresh
Future. The executor must inspect, read and deliver without yielding or
calling user code in between. No callback, thread or untrusted code may
modify this adapter. Private runtime attributes are optional evidence,
never a source of phase labels. No decision authorizes an action.
"""
import asyncio
from dataclasses import dataclass
from weakref import WeakSet

from phase_request_anonymous import _fork
from phase_request_marginal import _check_status, choices


@dataclass(frozen=True, slots=True)
class Estimate:
    task: asyncio.Task
    number: int
    mask: int | None


@dataclass(slots=True)
class _Job:
    stream: object
    number: int = 0
    busy: bool = False


@dataclass(slots=True)
class _Item:
    task: asyncio.Task
    job: _Job
    operation: tuple
    early: bool
    forecast: tuple | None
    claimed: bool | Estimate = False


def _direct(task, reply):
    """Reject delegation, wrapper futures, extra consumers and cancellation."""
    if task.done() or task.cancelling() or reply.done():
        return False
    if getattr(task, '_fut_waiter', None) is not reply:
        return False
    callbacks = getattr(reply, '_callbacks', None)
    if type(callbacks) is not list or len(callbacks) != 1:
        return False
    entry = callbacks[0]
    if type(entry) is not tuple or len(entry) != 2:
        return False
    wakeup = entry[0]
    return (getattr(wakeup, '__self__', None) is task and
            getattr(wakeup, '__name__', '') == 'task_wakeup')


class Waiter:
    """One-use reply binding. Missing both start observations leaves a gap.

    The host always knows the actual operation and the serial position.
    early and intake describe availability of the operation to the phase
    algorithm. Losing the binding itself must use discard(), not a guess.
    """

    def __init__(self, model, *, prepare=False):
        if type(prepare) is not bool:
            raise ValueError('boolean preparation mode required')
        self._loop = asyncio.get_running_loop()
        self._model = model
        self._prepare = prepare
        self._seen = WeakSet()
        self._jobs = {}
        self._items = {}

    def _here(self):
        if self._loop is not asyncio.get_running_loop():
            raise ValueError('another event loop')
        return asyncio.current_task()

    def register(self, task):
        self._here()
        if (type(task) is not asyncio.Task or task.get_loop() is not self._loop or
                task.done() or task.cancelling() or task in self._seen):
            raise ValueError('a fresh local task is required')
        self._seen.add(task)
        self._jobs[task] = _Job(self._model.stream())

    def close(self, task):
        self._here()
        if type(task) is not asyncio.Task or task not in self._jobs or self._jobs[task].busy:
            raise ValueError('unknown or unfinished work')
        del self._jobs[task]

    @staticmethod
    def _predict(job, operation):
        state = _fork(job.stream)
        answer = state.issue(job.number, *operation)
        if type(answer) is not int or not 1 <= answer <= 63:
            raise ValueError('invalid phase mask')
        return state, answer

    def accept(self, method, op, *, early=True):
        task = self._here()
        if type(task) is not asyncio.Task or task not in self._jobs or task.cancelling():
            raise ValueError('unregistered job')
        job = self._jobs[task]
        if job.busy or type(early) is not bool or op is None:
            raise ValueError('invalid or overlapping request')
        choices(method, op)
        operation = method, op
        preview = self._predict(job, operation) if self._prepare and early else None
        reply = self._loop.create_future()
        if type(reply) is not asyncio.Future:
            raise ValueError('unsupported return channel')
        job.busy = True
        self._items[reply] = _Item(task, job, operation, early, preview)
        return reply

    def inspect(self, reply, method, op, *, intake=True):
        self._here()
        if type(intake) is not bool or type(reply) is not asyncio.Future:
            raise ValueError('invalid observation')
        choices(method, op)
        item = self._items.get(reply)
        if item is None or item.claimed:
            return None
        item.claimed = True
        if (method, op) != item.operation or not _direct(item.task, reply):
            return None
        if item.forecast is None and (item.early or intake):
            item.forecast = self._predict(item.job, item.operation)
        mask = item.forecast[1] if item.forecast is not None else None
        decision = Estimate(item.task, item.job.number, mask)
        item.claimed = decision
        return decision

    def deliver(self, reply, decision, value, *, status=None):
        self._here()
        if type(reply) is not asyncio.Future or type(decision) is not Estimate:
            raise ValueError('a decision from this invocation is required')
        item = self._items.get(reply)
        if item is None or item.claimed is not decision or not _direct(item.task, reply):
            raise ValueError('obsolete or inconsistent return path')
        if status is not None:
            _check_status(status)
        if item.forecast is not None:
            item.forecast[0].finish(status)
            item.job.stream = item.forecast[0]
        self._retire(reply, item)
        reply.set_result(value)

    def _retire(self, reply, item):
        del self._items[reply]
        item.job.busy = False
        item.job.number += 1

    def discard(self, reply):
        """No result, no update from any forecast, consume the ordinal."""
        self._here()
        if type(reply) is not asyncio.Future or reply not in self._items:
            raise ValueError('unknown reply')
        self._retire(reply, self._items[reply])
        reply.cancel()
