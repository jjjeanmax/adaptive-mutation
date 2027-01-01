from unittest import TestCase

from phase_lifecycle454 import Ledger


class LedgerTests(TestCase):
    def test_child_waiting_in_queue_then_cancelled(self):
        s = Ledger(3)
        self.assertFalse(s.release())
        for i, (kind, ticket) in enumerate((("admit", 0), ("begin", 0),
                                            ("admit", 1), ("close", 0))):
            self.assertTrue(s.apply((3, i, kind, ticket)))
        self.assertEqual(s.view(), (3, 4, True, 1, 0))
        self.assertFalse(s.release())
        self.assertTrue(s.apply((3, 4, "close", 1)))
        self.assertTrue(s.release())
        self.assertFalse(s.apply((3, 5, "admit", 2)))
        self.assertFalse(s.release())

    def test_gap_and_repair(self):
        s = Ledger(3)
        s.apply((3, 0, "admit", 0))
        self.assertFalse(s.apply((3, 2, "close", 0)))
        self.assertFalse(s.release())
        self.assertTrue(s.release((3, 3, True, 0, 0)))
        for v in [(4, 3, True, 0, 0), (3, 1, True, 0, 0), (3, 3, False, 0, 0),
                  (3, 3, True, 1, 0), (3, 3, True, 0, 1)]:
            self.assertFalse(s.release(v))

    def test_other_generation_does_not_close_current_job(self):
        s = Ledger(2)
        s.apply((2, 0, "admit", 0))
        self.assertFalse(s.apply((1, 1, "close", 0)))
        self.assertTrue(s.valid)
        self.assertFalse(s.release())
        self.assertTrue(s.apply((2, 1, "close", 0)))
        self.assertTrue(s.release())
