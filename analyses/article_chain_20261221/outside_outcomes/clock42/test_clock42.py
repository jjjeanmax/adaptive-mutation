from unittest import TestCase

from clock42 import ELAPSED, WALL, seconds, status, verify


class Clock(TestCase):
    def test_published_clocks(self):
        report = verify()
        self.assertEqual((report["decision_s"], report["client_s"], report["last_s"]),
                         (64, 130, 344))
        self.assertEqual((report["client_minus_decision_s"], report["last_minus_decision_s"]),
                         (66, 280))
        self.assertEqual(report["client_status"], "after_cut")
        self.assertEqual(report["markers"], dict(earlier_receipt_unknown=3, at_cut=1, after_cut=5))
        self.assertEqual(report["proven_available"], 0)

    def test_earlier_does_not_imply_available(self):
        self.assertEqual(status(63, 64), "earlier_receipt_unknown")
        self.assertEqual(status(63, 64, 63), "available")
        self.assertEqual(status(63, 64, 64), "late_receipt")
        self.assertEqual(status(63, 64, 65), "late_receipt")
        self.assertEqual(status(64, 64, 64), "at_cut")
        self.assertEqual(status(130, 64, 130), "after_cut")

    def test_impossible_clocks(self):
        for args in ((130, 64, 63), (0, True), (2, 1, False), (-1, 0)):
            with self.assertRaises(ValueError):
                status(*args)
        with self.assertRaises(ValueError):
            seconds("04:27:60")

    def test_disagreeing_anchors_or_missing_markers(self):
        with self.assertRaises(ValueError):
            verify(wall=(*WALL[:2], "04:27:06", WALL[-1]))
        for marks in (ELAPSED[:-1], (*ELAPSED[:2], "1:04", *ELAPSED[3:]),
                      (ELAPSED[0], ELAPSED[2], ELAPSED[1], *ELAPSED[3:])):
            with self.assertRaises(ValueError):
                verify(elapsed=marks)
