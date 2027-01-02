import unittest

from phase_end486b import Retirement, RULES


class TestRetirement(unittest.TestCase):
    def setUp(self):
        self.target, self.side = object(), object()
        self.r = Retirement(self.target, self.side, 2)
        self.ticket = self.r.accept(self.target)

    def test_quiet_not_closed(self):
        self.r.receipt(self.target, self.ticket)
        self.r.sample(self.target, 2, 0, (True, True))
        self.assertFalse(self.r.stamps)

    def test_pending_delivery(self):
        r = self.r
        r.close(self.target)
        r.sample(self.target, 2, 0, (True, True))
        self.assertEqual(set(r.stamps), {'root', 'job'})
        self.assertFalse(r.receipt(self.side, self.ticket))
        self.assertFalse(r.receipt(self.target, object()))
        self.assertTrue(r.receipt(self.target, self.ticket))
        self.assertFalse(r.receipt(self.target, self.ticket))
        r.sample(self.target, 2, 0, (True, True))
        self.assertEqual(set(r.stamps), set(RULES))
        self.assertTrue(r.retained())

    def test_live_child(self):
        self.r.close(self.target)
        self.r.receipt(self.target, self.ticket)
        self.r.sample(self.target, 2, 1, (True, False))
        self.assertEqual(set(self.r.stamps), {'root', 'receipt'})

    def test_all_tickets_and_no_late_enrollment(self):
        other = self.r.accept(self.target)
        self.r.close(self.target)
        with self.assertRaises(ValueError):
            self.r.accept(self.target)
        self.r.receipt(self.target, self.ticket)
        self.r.sample(self.target, 2, 0, (True, True))
        self.assertNotIn('joint', self.r.stamps)
        self.r.receipt(self.target, other)
        self.r.sample(self.target, 2, 0, (True, True))
        old = self.r.stamps.copy()
        self.r.sample(self.target, 2, 0, (True, True))
        self.assertEqual(old, self.r.stamps)

    def test_snapshot_race(self):
        self.r.close(self.target)
        self.r.receipt(self.target, self.ticket)
        self.r.sample(self.target, 2, 1, (True, True))
        self.assertIn('handles', self.r.stamps)
        self.assertNotIn('joint', self.r.stamps)

    def test_reject_foreign_and_malformed(self):
        for args in [(self.side, 2, 0, (True, True)), (self.target, 2, -1, (True, True)),
                     (self.target, 1, 0, (True,)), (self.target, 2, 0, (1, True))]:
            with self.assertRaises(ValueError):
                self.r.sample(*args)
        with self.assertRaises(ValueError):
            self.r.close(self.side)


if __name__ == '__main__':
    unittest.main()
