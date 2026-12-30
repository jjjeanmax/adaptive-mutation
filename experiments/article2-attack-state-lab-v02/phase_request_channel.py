"""Passive admission estimates. Single trusted CPython event loop, no I/O.

The application owns the queue. A published channel is a Future, not a lane
number. A forecast may be used for measurement at enqueue, never as evidence
that the request reached the executor. The executor checks the selected
channel and the awaited task before reading and again before returning.
"""
import asyncio
from collections import Counter
from types import MappingProxyType
from weakref import WeakSet

from phase_request_anonymous import _fork
from phase_request_dual_suffix import DualSuffix, m
from phase_request_waiter import _direct, Estimate, Waiter


_COLUMNS = {('GET' if op in 'GDCRX' else 'POST', op): i
            for i, op in enumerate(m.OPS)}


def column(method, op):
    if type(method) is not str or type(op) is not str:
        raise ValueError('explicit operation required')
    idx = _COLUMNS.get((method, op))
    if idx is None:
        raise ValueError('unknown operation or incompatible method')
    return idx


def _key(s):
    history = s._stream
    # The adjacent rule only needs the immediately preceding symbol and
    # raw answer. The age and identity of the training stream play no role.
    if history._remaining or s._pending is not None:
        return None
    prev = s._previous
    at = history._next
    return (history._fine, history._broad,
            prev[1:] if prev is not None and prev[0]+1 == at else ())


class Outputs:
    """Immutable partial output table trained on complete histories.

    Unseen states and incomplete histories always use the source model.
    The input model, including its refinement and error tables, is frozen
    by the application before construction and must not be replaced.
    """
    def __init__(self, compiled, training, limit=16384):
        if type(compiled) is not DualSuffix or type(limit) is not int or limit < 0:
            raise ValueError('frozen dual model and a nonnegative limit required')
        self.source = compiled
        rows = {}
        for events in training:
            stream = compiled.stream()
            for i, (op, status, _) in enumerate(events):
                key = _key(stream)
                if key is not None and key not in rows and len(rows) < limit:
                    rows[key] = tuple(_fork(stream).issue(i, method, code)
                                      for method, code in _COLUMNS)
                stream.issue(i, 'GET' if op in 'GDCRX' else 'POST', op)
                stream.finish(status)
        self.rows = MappingProxyType(rows)

    def stream(self):
        return _Cursor(self)


class _Cursor:
    __slots__ = ('stream', 'model', 'row', 'pending', 'number', 'counts')

    def __init__(self, model):
        self.model = model
        self.stream = model.source.stream()
        self.pending = None
        self.number = 0
        self.counts = Counter()
        self.row = model.rows.get(_key(self.stream))

    def issue(self, number, method, op):
        if self.pending is not None or type(number) is not int or number < self.number:
            raise ValueError('busy or obsolete')
        if self.row is None or number != self.number or op is None:
            self.counts['fallback'] += 1
            answer = self.stream.issue(number, method, op)
            self.pending = (number, method, op, answer, False)
        else:
            answer = self.row[column(method, op)]
            self.pending = (number, method, op, answer, True)
            self.counts['hit'] += 1
        self.number = number+1
        return answer

    def finish(self, status, *, confirmed=None):
        if self.pending is None:
            raise ValueError('no active request')
        n, method, op, expected, hit = self.pending
        if status is not None:
            m._check_status(status)
        if confirmed is not None:
            group = m.choices(method, op)
            if type(confirmed) is not int or confirmed <= 0 or confirmed & ~group:
                raise ValueError('contradictory confirmation')
        if hit and self.stream._pending is None:
            actual = self.stream.issue(n, method, op)
            if actual != expected:
                raise RuntimeError('output table mismatch')
        self.stream.finish(status, confirmed=confirmed)
        self.pending = None
        self.row = self.model.rows.get(_key(self.stream))


class Preview(Waiter):
    """Baseline preview from 367B, observed already on the sending side."""
    def __init__(self, model):
        super().__init__(model, prepare=True)

    def publish(self, method, op):
        reply = self.accept(method, op)
        item = self._items[reply]
        return reply, Estimate(item.task, item.job.number, item.forecast[1])


class _Lane:
    __slots__ = ('task', 'cursor', 'reply', 'binding', 'operation', 'estimate', 'used')

    def __init__(self, task, cursor):
        self.task = task
        self.cursor = cursor
        self.clear()

    def clear(self):
        self.reply = self.binding = self.operation = self.estimate = None
        self.used = False


class Channel:
    """Publish with the actual current task. Unconfirmed calls never teach.

    Only one outstanding call per registered task. The identity of the
    selected return object, not queue position, selects the estimate.
    A failed or cancelled call consumes its serial number as a gap.
    """
    def __init__(self, model):
        if type(model) is not Outputs:
            raise ValueError('a fixed output table is required')
        self._model = model
        self._loop = asyncio.get_running_loop()
        self._lanes = {}
        self._seen = WeakSet()
        self._items = {}

    def _here(self):
        if asyncio.get_running_loop() is not self._loop:
            raise ValueError('wrong event loop')

    def register(self, task):
        self._here()
        if (type(task) is not asyncio.Task or task.get_loop() is not self._loop
                or task.done() or task.cancelling() or task in self._seen):
            raise ValueError('new local task required')
        self._seen.add(task)
        self._lanes[task] = _Lane(task, self._model.stream())

    def close(self, task):
        self._here()
        if (type(task) is not asyncio.Task or task not in self._lanes or
                self._lanes[task].reply is not None):
            raise ValueError('unknown or unfinished work')
        del self._lanes[task]

    def publish(self, method, op):
        task = asyncio.current_task()
        lane = self._lanes.get(task)
        if lane is None or lane.reply is not None or task.cancelling():
            raise ValueError('unexpected, overlapping or cancelled call')
        idx = column(method, op)
        cursor = lane.cursor
        n = cursor.number
        row = cursor.row
        if row is None:
            mask = _fork(cursor.stream).issue(n, method, op)
        else:
            mask = row[idx]
        reply = self._loop.create_future()
        if type(reply) is not asyncio.Future or reply.done() or reply in self._items:
            raise ValueError('fresh channel required')
        answer = Estimate(task, n, mask)
        lane.operation = idx
        lane.estimate = answer
        lane.reply = reply
        self._items[reply] = lane
        return reply, answer

    def inspect(self, reply, method, op):
        self._here()
        if type(reply) is not asyncio.Future:
            raise ValueError('invalid channel')
        lane = self._items.get(reply)
        if lane is None or lane.used:
            return None
        lane.used = True
        if column(method, op) != lane.operation or not _direct(lane.task, reply):
            return None
        lane.binding = lane.estimate
        return lane.binding

    def deliver(self, reply, estimate, value, *, status=None):
        self._here()
        if type(reply) is not asyncio.Future or type(estimate) is not Estimate:
            raise ValueError('invalid confirmation')
        lane = self._items.get(reply)
        if lane is None or lane.binding is not estimate or not _direct(lane.task, reply):
            raise ValueError('wrong or obsolete binding')
        if status is not None:
            m._check_status(status)
        cursor = lane.cursor
        op = m.OPS[lane.operation]
        result = cursor.issue(estimate.number, 'GET' if op in 'GDCRX' else 'POST', op)
        if result != estimate.mask:
            raise RuntimeError('observation changed')
        cursor.finish(status)
        del self._items[reply]
        lane.clear()
        reply.set_result(value)

    def discard(self, reply):
        self._here()
        if type(reply) is not asyncio.Future or reply not in self._items:
            raise ValueError('unknown channel')
        lane = self._items.pop(reply)
        lane.cursor.number += 1
        lane.cursor.row = None
        lane.clear()
        reply.cancel()
