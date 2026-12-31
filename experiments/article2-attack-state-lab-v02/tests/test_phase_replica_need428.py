from itertools import product
import unittest

from phase_replica_need428 import Need, estimate


class TestReplicaNeed(unittest.TestCase):
    def test_compare_both_possible_execution_orders(self):
        claims = (None, (1, 3), (2, 1), (2, 2), (2, 3))
        for replicas, own, other in product(product((1, 2), repeat=2), claims, claims):
            outcomes = set()
            for order in ((0, 1), (1, 0)):
                versions = list(replicas)
                applied = False
                for worker in order:
                    claim = (own, other)[worker]
                    if claim and claim[0] == 2:
                        for k in range(2):
                            if claim[1] & (1 << k) and versions[k] < 2:
                                versions[k] = 2
                                applied |= worker == 0
                outcomes.add(applied)
            result = outcomes.pop() if len(outcomes) == 1 else None
            self.assertEqual(estimate(Need(2, replicas, own, other, True)),
                             (1 in replicas, result))

    def test_neighbour_only_and_sole_holder(self):
        snap = Need(2, (2, 1), (2, 1), (2, 2), True)
        self.assertEqual(estimate(snap), (True, False))
        self.assertEqual(estimate(snap._replace(local=snap.other, other=snap.local)), (True, True))

    def test_cancel_stale_and_conflicting_assignments(self):
        snap = Need(3, (2, 3), (3, 1), (3, 1), True)
        self.assertEqual(estimate(snap), (True, None))
        for old in (None, (2, 3)):
            self.assertEqual(estimate(snap._replace(local=old)), (True, False))
            self.assertEqual(estimate(snap._replace(other=old)), (True, True))

    def test_incomplete_or_inconsistent(self):
        view = Need(2, (1, 2), (2, 1), None, True)
        self.assertEqual(estimate(view._replace(complete=False)), (True, None))
        for change in (dict(source=True), dict(complete=1),
                       dict(replicas=(3, 2)), dict(replicas=(False, 1)),
                       dict(local=(1, True)), dict(local=(2, 4)), dict(other=(1,))):
            self.assertEqual(estimate(view._replace(**change)), (None, None))
