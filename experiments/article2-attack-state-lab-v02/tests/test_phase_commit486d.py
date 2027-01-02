import unittest
from concurrent.futures import ThreadPoolExecutor
from itertools import permutations

from phase_commit486d import CommitEnd


class CommitTests(unittest.TestCase):
    def setUp(self):
        self.owner, self.other = object(), object()
        self.end = CommitEnd(self.owner, self.other, lambda: 21)
        self.keys = [self.end.register(self.owner) for _ in range(3)]

    def test_orders_and_close(self):
        for order in permutations(range(4)):
            reg = CommitEnd(self.owner, self.other, lambda: 10)
            tickets = [reg.register(self.owner) for _ in range(3)]
            for step, i in enumerate(order):
                if i == 3:
                    reg.close(self.owner)
                else:
                    status = 'cancel' if i == 1 else 'commit'
                    self.assertTrue(reg.confirm(self.owner, tickets[i], status))
                    self.assertFalse(reg.confirm(self.owner, tickets[i], 'commit'))
                self.assertEqual(reg.stamp, 10 if step == 3 else None)
                self.assertEqual(self.owner in reg.live, step < 3)
                self.assertIn(self.other, reg.live)

    def test_loss_duplicates_and_foreign(self):
        e = self.end
        e.close(self.owner)
        for key in self.keys[:2]:
            self.assertTrue(e.confirm(self.owner, key, 'commit'))
            self.assertFalse(e.confirm(self.owner, key, 'commit'))
        self.assertFalse(e.confirm(self.other, self.keys[2], 'commit'))
        self.assertFalse(e.confirm(self.owner, object(), 'commit'))
        self.assertFalse(e.confirm(self.owner, self.keys[2], 'cancel_requested'))
        self.assertIsNone(e.stamp)
        self.assertEqual(e.live, {self.owner, self.other})

    def test_registration_boundary(self):
        with self.assertRaises(ValueError):
            self.end.register(self.other)
        with self.assertRaises(ValueError):
            self.end.close(self.other)
        self.end.close(self.owner)
        with self.assertRaises(ValueError):
            self.end.register(self.owner)
        with self.assertRaises(ValueError):
            self.end.close(self.owner)

    def test_concurrent_duplicate(self):
        self.end.close(self.owner)
        with ThreadPoolExecutor(max_workers=4) as pool:
            outcomes = list(pool.map(lambda key: self.end.confirm(self.owner, key, 'commit'),
                                     self.keys*8))
        self.assertEqual(sum(outcomes), 3)
        self.assertEqual(self.end.stamp, 21)
        self.assertEqual(self.end.live, {self.other})
