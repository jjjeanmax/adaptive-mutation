import unittest
from itertools import product
from phase_demand_use import Snapshot, Slot, inspect, direct, CHECK, EXPAND, BOTH, UNKNOWN


def row(weight, priority, links=(17, 25)):
    return Slot(weight, priority, frozenset(links))


def frame(*slots, need=4):
    return Snapshot(1, slots, need, (17, 25))


class DemandUse(unittest.TestCase):
    def setUp(self):
        self.x = row(4, (1, 2))
        self.y = row(4, (6, 8), ())
        self.z = row(1, (4, 5))

    def test_two_causes_with_same_winner(self):
        v = inspect(frame(self.x, self.y, self.z), 1)
        self.assertEqual((v.starts, v.required, v.owner, v.essential), ((1, 2), 0, 2, BOTH))
        self.assertEqual(v.uses[0], ((1,), (2,), (5,)))
        self.assertEqual((direct(frame(self.x, self.y, self.z), 1), v.subset), (EXPAND, EXPAND))

    def test_low_demand_receiver(self):
        v = inspect(frame(self.x, self.y._replace(demand=1), self.z), 1)
        self.assertEqual((v.required, v.owner, v.essential, v.subset), (1, 2, CHECK, EXPAND))
        self.assertEqual(v.uses[1][1], (3,))

    def test_schedule_and_cancellation(self):
        v = inspect(frame(self.x, self.y._replace(active=False), self.z, need=0), 1)
        self.assertEqual((v.starts, v.owner, v.required, v.subset), ((0,), 4, 0, CHECK))
        self.assertEqual(v.uses[1][1], ())

    def test_joint_necessity(self):
        v = inspect(frame(self.x, self.y, self.z, need=8), 1)
        self.assertEqual((v.starts, v.required, v.owner), ((3,), 3, 2))

    def test_reply_dependent_and_tied(self):
        for scores in ((7, 1), (6, 8)):
            v = frame(self.x._replace(priority=scores), self.y, self.z)
            self.assertEqual(inspect(v, 1).owner, 3)
            self.assertEqual(direct(v, 1), BOTH)
        v = frame(self.x, self.y._replace(known=frozenset((17,))), self.z)
        self.assertEqual(direct(v, 1), BOTH)

    def test_no_assumption_on_missing_or_stale(self):
        for v in (None, frame(self.x, self.y, self.z, need=90),
                  frame(self.x, self.y._replace(demand=True), self.z),
                  frame(self.x, self.y, self.z)._replace(generation=0)):
            self.assertEqual(inspect(v, 1), UNKNOWN)
            self.assertEqual(direct(v, 1), BOTH)
        v = frame(self.x, self.y._replace(known=None), self.z)
        self.assertEqual(direct(v, 1), BOTH)

    def test_finite_grid(self):
        for weights in product(range(3), repeat=3):
            for threshold in range(7):
                for present in range(8):
                    slots = tuple(s._replace(demand=w, active=bool(present & 1 << i))
                                  for i, (w, s) in enumerate(zip(weights, (self.x, self.y, self.z))))
                    v = frame(*slots, need=threshold)
                    a = inspect(v, 1)
                    self.assertEqual(a.subset, direct(v, 1))
                    expected = set()
                    for m in range(8):
                        if m & ~present:
                            continue
                        demand = sum(weights[i] for i in range(3) if (1 << i) & m)
                        if demand >= threshold and all(demand - weights[i] < threshold
                                                       for i in range(3) if m & (1 << i)):
                            expected.add(m)
                    self.assertEqual(set(a.starts), expected)


if __name__ == "__main__":
    unittest.main()
