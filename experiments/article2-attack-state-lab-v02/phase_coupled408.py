"""Passive per-task prediction under missing responses in one trusted event loop.

Local CPython 3.12 experiment. Same restrictions as phase_request_waiter.
An awaiting task identifies the destination, never the meaning of its work.
Abandon on a missing request, a task restart or inconsistent delivery.
"""
import asyncio
from functools import lru_cache
from typing import NamedTuple
from weakref import WeakSet

from phase_request_channel import Channel, Estimate, _direct, column, m
from phase_request_graph402 import refine
from phase_request_predecessor import alternatives


def protect(base, graph):
    narrowed = refine(base, graph)
    return base if base & 1 and not narrowed & 1 else narrowed


class Projection(NamedTuple):
    coupled: int
    pooled: int
    plain: int


class Coupled:
    """Track joint states of the two models under the very same hidden code."""

    def __init__(self, base, training, *, limit=8192):
        if type(limit) is not int or limit <= 0 or len(base.initial) != 1:
            raise ValueError('invalid bound or initial state')
        self.initial = frozenset(((next(iter(base.initial)), None),))
        graph = training.freeze()
        groups = [set(values) for values in base.options]
        for _, op, status in training.vertices:
            m._check_status(status)
            groups[m.OPS.index(op)].add(status)
        for group in groups:
            # One more representative outside BOTH codebooks. A residual
            # representative used by the base may itself occur in the graph.
            other = next((s for s in range(100, 600) if s not in group), None)
            if other is not None:
                group.add(other)
        self.groups = tuple(tuple(sorted(g)) for g in groups)

        @lru_cache(maxsize=4096)
        def project(states, col):
            if not states:
                raise ValueError('no history')
            op = m.OPS[col]
            plain = pooled = coupled = 0
            pairs = set()
            for state, vertex in states:
                mask, pending = base.predict(frozenset((state,)), col)
                mask = alternatives(mask, op, state[2][:2])[-1]
                extra, dest = graph.predict(vertex, op)
                coupled |= protect(mask, extra)
                plain |= mask
                pooled |= extra
                pairs.add((pending, dest))
            return Projection(coupled, protect(plain, pooled), plain), frozenset(pairs)

        @lru_cache(maxsize=4096)
        def finish(pending, col, status):
            op = m.OPS[col]
            out = set()
            for code in self.groups[col] if status is None else (status,):
                canonical = base.normalize(col, code)
                for history, dest in pending:
                    vertex = graph.finish(dest, op, code)[0]
                    for state in base.advance(history, col, canonical):
                        out.add((state, vertex))
                        if len(out) > limit:
                            raise ValueError('joint history bound exceeded')
            if not out:
                raise ValueError('lost all histories')
            return frozenset(out)

        self.project, self.finish = project, finish

    def stream(self):
        return _Cursor(self)


class _Cursor:
    def __init__(self, model):
        self.model = model
        self.states = model.initial
        self.number = 0
        self.pending = None

    def issue(self, col):
        if self.pending is not None or type(col) is not int or not 0 <= col < len(m.OPS):
            raise ValueError('unknown or overlapping operation')
        result, pending = self.model.project(self.states, col)
        self.pending = pending, col
        return result

    def returned(self, status):
        if self.pending is None:
            raise ValueError('no pending operation')
        if status is not None:
            m._check_status(status)
        self.states = self.model.finish(*self.pending, status)
        self.pending = None
        self.number += 1


class TaskChannel(Channel):
    """Reuse the direct-wait guard and enrolment of 368; never skip an ordinal."""

    def __init__(self, model):
        if type(model) is not Coupled:
            raise ValueError('coupled model required')
        self._model = model
        self._loop = asyncio.get_running_loop()
        self._lanes = {}
        self._seen = WeakSet()
        self._items = {}

    def publish(self, method, op):
        self._here()
        task = asyncio.current_task()
        lane = self._lanes.get(task)
        if lane is None or lane.reply is not None or task.cancelling():
            raise ValueError('unexpected, overlapping or cancelled call')
        col = column(method, op)
        reply = self._loop.create_future()
        if type(reply) is not asyncio.Future or reply.done() or reply in self._items:
            raise ValueError('fresh channel required')
        projection = lane.cursor.issue(col)
        answer = Estimate(task, lane.cursor.number, projection.coupled)
        lane.operation, lane.estimate, lane.reply = col, answer, reply
        self._items[reply] = lane
        return reply, projection

    def deliver(self, reply, estimate, value, *, status=None):
        self._here()
        if type(reply) is not asyncio.Future or type(estimate) is not Estimate:
            raise ValueError('invalid confirmation')
        lane = self._items.get(reply)
        if lane is None or lane.binding is not estimate or not _direct(lane.task, reply):
            raise ValueError('wrong or obsolete binding')
        lane.cursor.returned(status)
        del self._items[reply]
        lane.clear()
        reply.set_result(value)

    def discard(self, reply):
        self._here()
        if type(reply) is not asyncio.Future or reply not in self._items:
            raise ValueError('unknown channel')
        lane = self._items.pop(reply)
        # There is no evidence this operation ran. Retire this registration.
        del self._lanes[lane.task]
        lane.clear()
        reply.cancel()
