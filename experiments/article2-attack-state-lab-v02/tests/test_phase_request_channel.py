import asyncio
import unittest

from phase_request_channel import Outputs, Channel, Preview, Estimate
from phase_request_dual_suffix import DualSuffix
from phase_request_calibrated import Filter
from phase_request_adjacent_errors import Errors


def build(limit=150):
    a = [(('C', 200, 0), ('D', 200, 1))]*23
    b = [(('G', 200, 0), ('D', 200, 3))]*17
    err = Errors()
    err.observe_transition(('C', 200, 1), 'D', 2, 5)
    source = DualSuffix(a, b, Filter(frozenset()), err)
    return Outputs(source, a+b, limit=limit)


class TableTest(unittest.TestCase):
    def test_limit_zero(self):
        m = build(0)
        s = m.stream()
        self.assertEqual(len(m.rows), 0)
        self.assertEqual(s.issue(0, 'GET', 'C'), 1)
        s.finish(200)
        self.assertEqual(s.issue(1, 'GET', 'D'), 34)
        self.assertEqual(s.counts['fallback'], 2)

    def test_hits_and_prior_status(self):
        table = build()
        for code in (200, 401, 403, None):
            s = table.stream()
            self.assertEqual(s.issue(0, 'GET', 'C'), 1)
            s.finish(code)
            # Unknown outcome keeps both possible past statuses. It does
            # not activate an adjacent correction for an observed failure.
            expected = {200: 34, 401: 10, 403: 10, None: 2}
            self.assertEqual(s.issue(1, 'GET', 'D'), expected[code])
            self.assertEqual(s.counts['hit'], 2 if code == 200 else 1)

    def test_missing_and_gap(self):
        table = build()
        s, r = table.stream(), table.source.stream()
        for i, op, status in [(0,'C',200), (2,'D',200), (3,None,200),
                              (4,'G',None), (8,'C',403), (9,'D',200)]:
            self.assertEqual(s.issue(i, 'GET', op), r.issue(i, 'GET', op))
            s.finish(status)
            r.finish(status)
        self.assertEqual(s.counts['fallback'], 5)

    def test_invalid_input_recoverable(self):
        s = build().stream()
        with self.assertRaises(ValueError):
            s.issue(0, 'POST', 'C')
        s.issue(0, 'GET', 'C')
        with self.assertRaises(ValueError):
            s.issue(1, 'GET', 'D')
        with self.assertRaises(ValueError):
            s.finish(200, confirmed=0)
        with self.assertRaises(ValueError):
            s.finish(700)
        s.finish(200)
        with self.assertRaises(ValueError):
            s.issue(0, 'GET', 'C')
        self.assertEqual(s.issue(1, 'GET', 'D'), 34)


class ChannelTest(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.table = build()
        self.w = Channel(self.table)
        self.q = asyncio.Queue()

    async def waiting(self):
        async def caller():
            reply, early = self.w.publish('GET','C')
            self.q.put_nowait((reply, early))
            return await reply
        task = asyncio.create_task(caller())
        self.w.register(task)
        reply, early = await self.q.get()
        return task, reply, early

    async def test_real_route_swap(self):
        t, a, x = await self.waiting()
        u, b, y = await self.waiting()
        self.assertIs(self.w.inspect(b,'GET','C'), y)
        self.assertIs(self.w.inspect(a,'GET','C'), x)
        with self.assertRaises(ValueError):
            self.w.deliver(b,x,1,status=200)
        with self.assertRaises(ValueError):
            self.w.deliver(a, Estimate(t,0,1),2,status=200)
        self.w.deliver(b,y,101,status=200)
        self.w.deliver(a,x,202,status=200)
        self.assertEqual(await asyncio.gather(t,u), [202,101])
        self.assertIsNone(self.w.inspect(a,'GET','C'))
        self.w.close(t)
        with self.assertRaises(ValueError):
            self.w.register(t)

    async def test_cancel_after_check(self):
        t, a, x = await self.waiting()
        self.assertIs(self.w.inspect(a,'GET','C'), x)
        t.cancel()
        with self.assertRaises(ValueError):
            self.w.deliver(a,x,0)
        self.w.discard(a)
        with self.assertRaises(asyncio.CancelledError):
            await t
        self.w.close(t)

    async def test_mismatch_and_replay(self):
        t, a, x = await self.waiting()
        self.assertIsNone(self.w.inspect(a,'GET','D'))
        self.assertIsNone(self.w.inspect(a,'GET','C'))
        with self.assertRaises(ValueError):
            self.w.deliver(a,x,0)
        self.w.discard(a)
        with self.assertRaises(asyncio.CancelledError):
            await t

    async def test_delegation(self):
        async def child(reply):
            self.q.put_nowait(reply)
            return await reply
        async def caller():
            reply, _ = self.w.publish('GET','C')
            return await asyncio.create_task(child(reply))
        t=asyncio.create_task(caller())
        self.w.register(t)
        a=await self.q.get()
        self.assertIsNone(self.w.inspect(a,'GET','C'))
        self.w.discard(a)
        with self.assertRaises(asyncio.CancelledError):
            await t

    async def test_discard_does_not_teach(self):
        self.w.register(asyncio.current_task())
        a, x = self.w.publish('GET','C')
        with self.assertRaises(ValueError):
            self.w.publish('GET','D')
        self.w.discard(a)
        b, y = self.w.publish('GET','D')
        self.assertEqual(y.number, 1)
        self.assertEqual(y.mask,self.table.source.stream().issue(1,'GET','D'))
        self.w.discard(b)

    async def test_comparison_arm(self):
        self.w = Preview(self.table.source)
        t, a, x = await self.waiting()
        answer=self.w.inspect(a,'GET','C')
        self.assertEqual(x, answer)
        self.w.deliver(a,answer,42,status=200)
        self.assertEqual(await t,42)
        self.w.close(t)
