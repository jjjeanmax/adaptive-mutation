import asyncio
from contextvars import Context
import unittest

from phase_schedule488b import CURRENT, Activity, Scheduled


class WorkLifetime(unittest.TestCase):
    def test_interleaving_and_duplicate(self):
        out = []
        a = Activity(out.append)
        owner, other = object(), object()
        a.add(owner)
        a.add(other)
        a.add(owner, timer=True)
        a.done(owner, first=True)
        self.assertEqual(out, [(owner, 'root'), (owner, 'tasks')])
        self.assertFalse(a.add(owner))
        a.done(owner, timer=True)
        self.assertEqual(len(out), 2)
        a.done(owner)
        self.assertEqual(out[-1], (owner, 'scope'))
        self.assertRaises(ValueError, a.done, owner)
        self.assertNotIn((other, 'root'), out)

    def simulate(self, detach=False):
        out = []
        loop = Scheduled(out.append)
        self.addCleanup(loop.close)
        owner = object()

        async def late():
            await asyncio.sleep(.001)
            out.append((owner, 'write'))

        async def root():
            cancelled = loop.call_later(1, lambda: out.append('unexpected'))
            cancelled.cancel()
            loop.call_later(.005, lambda: loop.create_task(late()),
                            context=Context() if detach else None)

        token = CURRENT.set(owner)
        try:
            loop.create_task(root())
        finally:
            CURRENT.reset(token)
        loop.run_until_complete(asyncio.sleep(.04))
        return [v for k, v in out if k is owner]

    def test_context_flows_through_timer_and_child(self):
        self.assertEqual(self.simulate(), ['root', 'tasks', 'write', 'scope'])

    def test_explicit_break(self):
        self.assertEqual(self.simulate(True), ['root', 'tasks', 'scope', 'write'])

    def test_cancel_during_callback(self):
        out = []
        loop = Scheduled(out.append)
        self.addCleanup(loop.close)
        owner = object()

        async def root():
            handle = loop.call_later(.001, lambda: handle.cancel())

        ctx = Context()
        ctx.run(CURRENT.set, owner)
        loop.create_task(root(), context=ctx)
        loop.run_until_complete(asyncio.sleep(.02))
        self.assertEqual(out.count((owner, 'scope')), 1)
