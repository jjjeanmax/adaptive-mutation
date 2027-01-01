import unittest
from dataclasses import replace
from threading import Event, Thread

from phase_allocation443 import Snapshot, Slot, uses, feasible, UNKNOWN


class UsesTest(unittest.TestCase):
    def setUp(self):
        self.snap = Snapshot(5, 7, tuple(map(frozenset, ((0,1), (0,2), (1,3), (2,)))),
                             (2, 1, 1, 1))

    def test_multiple_sinks_single_role(self):
        full = (frozenset((0,1)),)*2
        self.assertEqual(uses(Snapshot(1, 4, full, (1,1)), 1, 0), 1)
        self.assertEqual(uses(Snapshot(1, 4, full, (2,1)), 1, 0), UNKNOWN)
        self.assertEqual(uses(self.snap, 5, 0), 1)
        self.assertEqual(uses(self.snap, 5, 1), 2)

    def test_snapshot_requires_current_complete_valid_data(self):
        s = self.snap
        for bad in (None, replace(s, count=6), replace(s, generation=4),
                    replace(s, types=(False,)*4), replace(s, types=(1,)),
                    replace(s, rows=(frozenset([0,5]),)+s.rows[1:]),
                    replace(s, rows=tuple(map(set,s.rows)))):
            self.assertEqual(uses(bad, 5, 0), UNKNOWN)
        for bad in (True, -1, 4, 0.0, None):
            self.assertEqual(uses(s, 5, bad), UNKNOWN)

    def test_infeasible_never_forces_a_destination(self):
        rows = (frozenset([0]),)*2
        self.assertEqual(feasible(rows, 1), frozenset())
        self.assertEqual(uses(Snapshot(2, 2, rows, (2,1)), 2, 0), UNKNOWN)

    def test_long_chain(self):
        rows = tuple(frozenset((i,i+1)) for i in range(1500))+(frozenset([0]),)
        self.assertEqual(feasible(rows, 0), frozenset([1]))


class SlotTest(unittest.TestCase):
    def test_idle_without_new_task(self):
        s = Slot()
        self.assertFalse(s.publish(0, 1))
        s.begin(1)
        self.assertTrue(s.publish(1, 2))
        self.assertFalse(s.publish(1, 1))
        self.assertEqual(s.peek(1)[0][0], 2)
        self.assertTrue(s.end(1))
        self.assertFalse(s.publish(1, 2))
        self.assertIsNone(s.peek(1)[0])
        with self.assertRaises(ValueError):
            s.begin(1)

    def test_late_result_cannot_replace_or_revoke(self):
        s = Slot()
        s.begin(1)
        released, results = Event(), []

        def late():
            released.wait()
            results.extend((s.publish(1, 2), s.end(1)))

        t = Thread(target=late)
        t.start()
        s.begin(2)
        s.publish(2, 1)
        released.set()
        t.join()
        self.assertEqual(results, [False,False])
        self.assertEqual(s.peek(2)[0][0], 1)
        self.assertIsNone(s.peek(1)[0])

    def test_malformed_input(self):
        s = Slot()
        with self.assertRaises(ValueError):
            s.begin(True)
        s.begin(1)
        self.assertFalse(s.publish(True,1))
        self.assertFalse(s.publish(1,True))
        self.assertFalse(s.end(True))
        self.assertFalse(s.publish(1,0))
        self.assertTrue(s.publish(1,3))
        self.assertIsNone(s.peek(True)[0])
