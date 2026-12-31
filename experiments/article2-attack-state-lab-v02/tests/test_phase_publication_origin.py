import unittest

from phase_publication_origin import ALL, Key, Ledger, Publication, UNKNOWN, decide


class Tests(unittest.TestCase):
    def setUp(self):
        self.k = Key(9, 5, 6, 1)
        self.p = Publication(self.k, 32, 27)
        self.l = Ledger()
        self.l.publish(self.p)

    def test_channels_do_not_exclude_routine(self):
        for op in range(1, 6):
            for a, code in ((32, 1), (27, 2)):
                x = decide(self.p, self.k, a, op)
                self.assertEqual((x.origin, x.possible, x.assumed),
                                 (code, 1 | (1 << op), 1 if code == 1 else 1 << op))
                self.assertFalse(x.automatic_defender_action_authorized)

    def test_shared(self):
        x = decide(Publication(self.k, 27, 27), self.k, 27, 2)
        self.assertEqual((x.origin, x.possible, x.assumed), (3, 5, 5))

    def test_lost(self):
        for p in (Publication(self.k, 32, None), Publication(self.k, True, 27)):
            self.assertEqual(decide(p, self.k, 32, 2), UNKNOWN)
        for k in (None, tuple(self.k), self.k._replace(attempt=True)):
            self.assertEqual(decide(self.p, k, 32, 1), UNKNOWN)
        for arg in (0, 6, False, 'q1'):
            self.assertEqual(decide(self.p, self.k, 32, arg), UNKNOWN)
        for alias in (None, True, 33):
            self.assertEqual(decide(self.p, self.k, alias, 2), UNKNOWN)

    def test_opaque_operation(self):
        self.assertEqual(decide(self.p, self.k, 27, None).possible, ALL)
        self.assertEqual(decide(self.p, self.k, 27, None).assumed, ALL-1)

    def test_duplicate(self):
        self.assertNotEqual(self.l.accept(self.k, 32, 3), UNKNOWN)
        self.assertEqual(self.l.accept(self.k, 27, 3), UNKNOWN)
        self.assertEqual(self.l.current(self.k), UNKNOWN)
        with self.assertRaises(ValueError):
            self.l.publish(self.p)

    def test_reissue(self):
        self.assertTrue(self.l.cancel(self.k))
        self.assertEqual(self.l.accept(self.k, 32, 1), UNKNOWN)
        for k in (self.k._replace(attempt=2), self.k._replace(generation=7)):
            self.l.publish(self.p._replace(key=k))
            self.assertEqual(self.l.current(k), UNKNOWN)
            d = self.l.accept(k, 27, 3)
            self.assertEqual(d.origin, 2)
            self.assertFalse(self.l.cancel(self.k))
            self.assertEqual(self.l.accept(self.k, 32, 2), UNKNOWN)
            self.assertEqual(self.l.current(k), d)
            with self.assertRaises(ValueError):
                self.l.publish(self.p)

    def test_foreign(self):
        for k in (self.k._replace(worker=1), self.k._replace(task=7)):
            self.assertEqual(self.l.accept(k, 27, 2), UNKNOWN)
            with self.assertRaises(ValueError):
                self.l.publish(self.p._replace(key=k))

    def test_lost_cancellation_not_observable(self):
        original = self.l.accept(self.k, 27, 2)
        self.assertEqual(original.assumed, 4)
        self.assertEqual(original.possible, 5)
        self.assertEqual(self.l.current(self.k), original)
        self.assertTrue(self.l.cancel(self.k))
        self.assertEqual(self.l.current(self.k), UNKNOWN)
