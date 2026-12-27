import unittest

from phase_case_receiver import ReceiverHistory
from phase_case_resolution import BOTH


class ReceiverTest(unittest.TestCase):
    def setUp(self):
        self.model = ReceiverHistory()
        self.sig = ("signal",)
        self.x, self.y = ("x",), ("y",)

    def test_strictly_earlier_same_org_and_signal(self):
        self.model.receive(3, 5, self.sig, self.x, True)
        with self.assertRaises(ValueError):
            self.model.observe(3, 5, self.sig, self.x, complete=True)
        for org, signal in [(4, self.sig), (5, ("other",))]:
            r = self.model.observe(4, org, signal, self.x, complete=True)
            self.assertEqual((r.matched_counts, r.local_counts), ((0, 0), (0, 0)))
            self.assertEqual(r.detailed.stable, BOTH)
        with self.assertRaises(ValueError):
            self.model.receive(2, 5, self.sig, self.x, False)

    def test_unknown_is_not_no_context(self):
        for i in range(20):
            self.model.receive(i, 2, self.sig, self.x, True)
        for field in (self.x, self.y):
            answer = self.model.observe(24, 2, self.sig, field, complete=True)
            if field == self.x:
                self.assertEqual(answer.detailed, answer.local)
                self.assertEqual(answer.detailed.stable, 2)
            else:
                self.assertEqual(answer.detailed.stable, BOTH)
                self.assertEqual(answer.detailed.hits, answer.detailed.total)
        for field, complete in [(self.x, False), (self.x, 1), ((), True), (None, True)]:
            answer = self.model.observe(24, 2, self.sig, field, complete=complete)
            self.assertEqual(answer.detailed.stable, BOTH)
            self.assertEqual(answer.matched_counts, (0, 0))

    def test_smoothed_probability_and_direct_verdict_are_separate(self):
        for i in range(20):
            self.model.receive(i, 2, self.sig, self.x, True)
            self.model.receive(i, 2, self.sig, self.y, False)
        r = self.model.observe(24, 2, self.sig, self.x, complete=True)
        self.assertEqual((r.matched_counts, r.local_counts), ((20, 20), (20, 40)))
        self.assertEqual(28 * r.detailed.hits, 24 * r.detailed.total)
        self.assertEqual((r.local.stable, r.detailed.stable), (BOTH, 2))

    def test_same_time_batch_and_no_target_feedback(self):
        self.model.receive(2, 1, self.sig, self.y, True)
        self.model.receive(2, 1, self.sig, self.x, False)
        a = self.model.observe(5, 1, self.sig, self.x, complete=True)
        b = self.model.observe(5, 1, self.sig, self.x, complete=True)
        self.assertEqual(a, b)
        self.assertEqual(9 * a.detailed.hits, 4 * a.detailed.total)
        self.assertEqual(a.detailed.stable, BOTH)
        with self.assertRaises(ValueError):
            self.model.observe(4, 1, self.sig, self.x, complete=True)
