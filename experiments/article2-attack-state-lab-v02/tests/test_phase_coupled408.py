import asyncio
from functools import reduce
from itertools import product
from operator import or_
import unittest

from phase_coupled408 import Coupled, TaskChannel, protect
from phase_request_graph402 import Training
from phase_request_channel import column
from phase_request_predecessor import alternatives
from test_phase_response_branches import fixture


def models(limit=8192):
    train = Training()
    for i, status in enumerate((100, 200, 400, 401, 405)):
        previous = train.add(None, (i, 'G', status), initial=True)
        for k in (0, 1, 3):
            train.add(previous, (k, 'G', 200))
    base = fixture()
    return Coupled(base, train, limit=limit), base, train.freeze()


def reference(codes, base, graph):
    previous = ()
    stream = base.stream()
    state = None
    for i, code in enumerate((*codes, None)):
        plain = alternatives(stream.issue(i, 'GET', 'G'), 'G', previous)[-1]
        mask, dest = graph.predict(state, 'G')
        if code is None:
            return protect(plain, mask)
        state = graph.finish(dest, 'G', code)[0]
        stream.finish(code)
        previous = ('G', code)


class TestProject(unittest.TestCase):
    def test_exact_concrete_union(self):
        model, base, graph = models()
        col = column('GET', 'G')
        reps = (100, 200, 400, 401, 404, 405, 409, 599)
        self.assertIn(405, model.groups[col])
        self.assertTrue(set(model.groups[col]) - set(reps))
        for pattern in product((None, 401, 200), repeat=3):
            cursor = model.stream()
            for code in pattern:
                cursor.issue(col)
                cursor.returned(code)
            expected = reduce(or_, (reference(seq, base, graph)
                                     for seq in product(*(reps if x is None else (x,)
                                                          for x in pattern))))
            self.assertEqual(expected, cursor.issue(col).coupled)

    def test_pooling_loses_supported_phase(self):
        # Distinct states reach B that is not a subset of its A.
        x, y = (2, 4), (4, 4)
        self.assertEqual(protect(*x) | protect(*y), 6)
        self.assertEqual(protect(x[0] | y[0], x[1] | y[1]), 4)

    def test_incompatible_graph_rejected_before_registration(self):
        graph = Training()
        graph.add(None, (3, 'G', 0), initial=True)
        with self.assertRaises(ValueError):
            Coupled(fixture(), graph)

    def test_bound_and_order(self):
        cur = models(1)[0].stream()
        with self.assertRaises(ValueError):
            cur.returned(200)
        cur.issue(0)
        with self.assertRaises(ValueError):
            cur.issue(0)
        with self.assertRaises(ValueError):
            cur.returned(True)
        with self.assertRaises(ValueError):
            cur.returned(None)

    def test_model_does_not_consume_current_response(self):
        model = models()[0]
        cases = []
        for code in (200, 401, None):
            c = model.stream()
            cases.append(c.issue(0))
            c.returned(code)
        self.assertEqual(len(set(cases)), 1)


class TestChannel(unittest.IsolatedAsyncioTestCase):
    async def test_reverse_order_and_replay(self):
        ch = TaskChannel(models()[0])
        calls = asyncio.Queue()

        async def task():
            for i in range(2):
                reply, value = ch.publish('GET', 'G')
                with self.assertRaises(ValueError):
                    ch.publish('GET', 'G')
                calls.put_nowait((asyncio.current_task(), reply, value))
                self.assertEqual(await reply, i)

        tasks = [asyncio.create_task(task()) for _ in range(21)]
        for t in tasks:
            ch.register(t)
        for i in range(2):
            items = [await calls.get() for t in tasks]
            self.assertEqual({x[0] for x in items}, set(tasks))
            for t, reply, value in reversed(items):
                offered = ch.inspect(reply, 'GET', 'G')
                self.assertIs(offered.task, t)
                self.assertEqual((offered.number, offered.mask), (i, value.coupled))
                self.assertIsNone(ch.inspect(reply, 'GET', 'G'))
                ch.deliver(reply, offered, i, status=200)
                with self.assertRaises(ValueError):
                    ch.deliver(reply, offered, i, status=200)
        await asyncio.gather(*tasks)
        for t in tasks:
            ch.close(t)

    async def test_failed_match_and_discard(self):
        ch = TaskChannel(models()[0])
        queue = asyncio.Queue()

        async def task():
            reply, _ = ch.publish('GET', 'G')
            queue.put_nowait(reply)
            await reply

        t = asyncio.create_task(task())
        ch.register(t)
        reply = await queue.get()
        self.assertIsNone(ch.inspect(reply, 'GET', 'D'))
        self.assertIsNone(ch.inspect(reply, 'GET', 'G'))
        ch.discard(reply)
        with self.assertRaises(ValueError):
            ch.register(t)
        with self.assertRaises(asyncio.CancelledError):
            await t
