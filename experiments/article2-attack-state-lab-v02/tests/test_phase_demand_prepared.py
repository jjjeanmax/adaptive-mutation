import unittest

from phase_demand_use import Slot, Snapshot, BOTH, CHECK, EXPAND
from phase_demand_prepared import Plan, Prepared


def register(view):
    return Plan(tuple((s.demand, s.priority, s.active) for s in view.slots), view.generation)


class Alternatives(unittest.TestCase):
    def setUp(self):
        old = Slot(7, (9, 9), frozenset((11, 12)))
        new = Slot(2, (2, 2), frozenset((15, 17)))
        other = Slot(1, (1, 1), frozenset((99, 100)))
        self.x = Snapshot(1, (old, new, other), 5, (11, 12))
        self.y = Snapshot(2, (old._replace(priority=(2, 2)),
                             new._replace(priority=(9, 9)), other), 5, (11, 12))
        self.a, self.b = register(self.x), register(self.y)
        self.epoch = object()
        self.plan = Prepared(self.a, self.b, self.epoch, self.x, self.y)

    def test_change_without_prior_label(self):
        self.assertEqual(self.plan.select(self.a, self.epoch), CHECK)
        self.assertEqual(self.plan.select(self.b, self.epoch), EXPAND)

    def test_wrong_work_and_missing_snapshot(self):
        self.assertEqual(self.plan.select(register(self.x), self.epoch), BOTH)
        self.assertEqual(self.plan.select(self.b, None), BOTH)
        self.assertEqual(self.plan.select(self.a, object()), BOTH)
        self.assertEqual(self.plan.select(None, self.epoch), BOTH)
        self.assertEqual(Prepared(self.a, self.b, self.epoch, self.x, None)
                         .select(self.b, self.epoch), BOTH)

    def test_inconsistent_alternative_is_not_a_valid_registration(self):
        corrupt = self.y.slots[0]._replace(known=frozenset())
        for view in (self.x, self.y._replace(replies=(12, 11)),
                     self.y._replace(slots=(corrupt, *self.y.slots[1:])),
                     self.y._replace(generation=5), self.y._replace(budget=4)):
            bank = Prepared(self.a, self.b, self.epoch, self.x, view)
            self.assertEqual(bank.select(self.a, self.epoch), BOTH)
            self.assertEqual(bank.select(self.b, self.epoch), BOTH)

    def test_unknown_value_is_not_guessed(self):
        z = self.y._replace(slots=(self.y.slots[0], self.y.slots[1]._replace(priority=(1, 9)),
                                   self.y.slots[2]))
        b = register(z)
        bank = Prepared(self.a, b, self.epoch, self.x, z)
        self.assertEqual(bank.select(b, self.epoch), BOTH)
        self.assertEqual(bank.select(self.a, self.epoch), CHECK)


if __name__ == "__main__":
    unittest.main()
