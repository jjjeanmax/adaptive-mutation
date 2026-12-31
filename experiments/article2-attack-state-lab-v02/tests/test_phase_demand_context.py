import asyncio
from contextvars import ContextVar
import unittest

from phase_demand_use import CHECK, EXPAND, BOTH
from phase_demand_context import (Route, Ledger, Switch, Accumulator,
                                  instant, fixed_only, reachable)


class Captured(unittest.TestCase):
    def setUp(self):
        token = self.token = object()
        x, y = (3, (5, 5), True), (2, (2, 2), True)
        z = (9, (9, 9), False)
        self.r = Route(token, (x, y, z))
        self.s = Route(token, (y, x, z))
        self.known = frozenset((11, 12))
        self.m = Ledger(token, (self.known, frozenset(), frozenset()))
        self.args = (token, 5, (11, 12))

    def test_locked(self):
        self.assertEqual(reachable(self.r, self.m, *self.args), CHECK)
        self.assertEqual(reachable(self.s, self.m, *self.args), EXPAND)

    def test_foreign(self):
        for other in (None, object(), 0):
            self.assertEqual(reachable(self.r, self.m, other, 5, (11, 12)), BOTH)
        swap = Switch(self.r, self.r._replace(attempt=object()))
        self.assertEqual(reachable(swap, self.m, *self.args), BOTH)
        self.assertEqual(reachable(self.r, self.m._replace(attempt=object()), *self.args), BOTH)

    def test_invalid_or_partial(self):
        for r in (None, self.r._replace(entries=list(self.r.entries)),
                  self.r._replace(entries=(None,) * 3),
                  self.r._replace(entries=((3, [1, 2], True),) * 3)):
            self.assertEqual(reachable(r, self.m, *self.args), BOTH)
        for maps in (None, (set(),) * 3, (None,) * 3, (frozenset({-1}),) * 3):
            self.assertEqual(reachable(self.r, Ledger(self.token, maps), *self.args), BOTH)
        self.assertEqual(reachable(self.r, self.m, self.token, 20, (11, 12)), BOTH)
        self.assertEqual(reachable(self.r, self.m, self.token, 5, (11, 11)), BOTH)

    def test_unstable(self):
        swap = Switch(self.r, self.s)
        self.assertEqual(instant(swap, self.m, *self.args), CHECK)
        self.assertEqual(reachable(swap, self.m, *self.args), BOTH)
        swap.select(1)
        self.assertEqual(instant(swap, self.m, *self.args), EXPAND)
        self.assertEqual(reachable(swap, self.m, *self.args), BOTH)
        for index in (-1, 2, True):
            with self.assertRaises(ValueError):
                swap.select(index)

    def test_unanimity_without_fixed_owner(self):
        maps = Ledger(self.token, (self.known,) * 3)
        swap = Switch(self.r, self.s)
        self.assertEqual(fixed_only(swap, maps, *self.args), BOTH)
        self.assertEqual(reachable(swap, Accumulator(maps), *self.args), CHECK)
        self.assertEqual(reachable(swap, Ledger(self.token, (frozenset(),) * 3),
                                   *self.args), EXPAND)

    def test_append_only(self):
        maps = Accumulator(self.m)
        self.assertEqual(reachable(self.r, maps, *self.args), CHECK)
        self.assertEqual(reachable(self.s, maps, *self.args), BOTH)
        maps.add(1, 11)
        self.assertEqual(reachable(self.s, maps, *self.args), BOTH)
        maps.add(1, 12)
        self.assertEqual(reachable(self.s, maps, *self.args), CHECK)
        self.assertEqual(self.m.links[1], frozenset())
        for item in ((True, 11), (0, -1), (3, 10)):
            with self.assertRaises(ValueError):
                maps.add(*item)

    def test_captured_context_does_not_freeze_a_reference(self):
        async def sample():
            route = ContextVar("route")
            async def consumer():
                return instant(route.get(), self.m, *self.args)
            route.set(self.r)
            bound = asyncio.create_task(consumer())
            swap = Switch(self.r, self.s)
            route.set(swap)
            shared = asyncio.create_task(consumer())
            route.set(self.s)
            swap.select(1)
            return await bound, await shared
        self.assertEqual(asyncio.run(sample()), (CHECK, EXPAND))


if __name__ == "__main__":
    unittest.main()
