import asyncio
import unittest

import test_phase_request_channel as prior
from phase_request_factored import Fused, factor


class FactorTest(unittest.TestCase):
    def test_unseen_joint_states_and_expansion(self):
        table = factor(prior.build(0).source)
        for code, expected in ((200, 34), (401, 10), (403, 10)):
            s = table.stream()
            self.assertEqual(s.issue(0, 'GET', 'C'), 1)
            s.finish(code)
            self.assertEqual(s.issue(1, 'GET', 'D'), expected)
            s.finish(200)
            self.assertEqual(s.counts, {'hit': 2})

    def test_gaps_and_missing_outcomes(self):
        table = factor(prior.build().source)
        s, r = table.stream(), table.source.stream()
        for i, op, status in [(0,'C',200), (2,'D',200), (3,None,200),
                              (4,'G',None), (8,'C',403), (9,'D',200)]:
            self.assertEqual(s.issue(i, 'GET', op), r.issue(i, 'GET', op))
            s.finish(status)
            r.finish(status)
        self.assertEqual(s.counts['fallback'], 5)


class TicketTest(prior.ChannelTest):
    async def asyncSetUp(self):
        self.table = factor(prior.build(0).source)
        self.w = Fused(self.table)
        self.q = asyncio.Queue()

    async def test_reject_equal_copy(self):
        t, a, x = await self.waiting()
        copy = a._replace()
        self.assertEqual(a, copy)
        self.assertIsNone(self.w.inspect(copy,'GET','C'))
        with self.assertRaises(ValueError):
            self.w.discard(copy)
        self.assertIs(x, self.w.inspect(a,'GET','C'))
        with self.assertRaises(ValueError):
            self.w.deliver(a,copy,3,status=200)
        self.w.deliver(a,x,4,status=200)
        self.assertEqual(await t,4)

    async def test_extra_callback(self):
        t, a, x = await self.waiting()
        a.reply.add_done_callback(lambda future: None)
        self.assertIsNone(self.w.inspect(a,'GET','C'))
        with self.assertRaises(ValueError):
            self.w.deliver(a,x,0)
        self.w.discard(a)
        with self.assertRaises(asyncio.CancelledError):
            await t
