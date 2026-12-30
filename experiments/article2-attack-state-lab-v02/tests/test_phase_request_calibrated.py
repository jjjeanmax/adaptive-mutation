import unittest

from phase_request_calibrated import Calibration, Calibrated, Contiguous, Filter


class CalibrationTest(unittest.TestCase):
    def record(self, c, archive, group, q=2, base=5, answer=4, prep=False):
        c.record(archive, group, 'C', base, answer, truth=q, preparation=prep)

    def test_duplicates_and_one_cohort_do_not_suffice(self):
        c = Calibration()
        for i in range(10):
            self.record(c, 0, i)
            self.record(c, 1, 0)
        self.assertEqual(c.freeze().decide(5, 4, 'C'), 5)
        self.record(c, 1, 1)
        self.assertEqual(c.freeze().decide(5, 4, 'C'), 4)
        self.assertEqual(c.freeze().decide(5, 4, 'D'), 5)
        self.assertEqual(c.freeze().decide(5, 4, None), 5)
        self.assertEqual(c.freeze().decide(7, 4, 'C'), 7)

    def test_negative_example_overrides_positive_support(self):
        c = Calibration()
        for a in range(2):
            for i in range(2):
                self.record(c, a, i)
        first = c.freeze()
        self.record(c, 1, 4, q=0)
        self.assertEqual(c.freeze().decide(5, 4, 'C'), 5)
        self.assertEqual(first.decide(5, 4, 'C'), 4)

    def test_onset_ambiguity_vetoes_even_recorded_label(self):
        c = Calibration()
        for a in range(2):
            for i in range(2):
                self.record(c, a, i, 0, 3, 1)
        self.assertEqual(c.freeze().decide(3, 1, 'C'), 1)
        self.record(c, 0, 2, 0, 3, 1, True)
        self.assertEqual(c.freeze().decide(3, 1, 'C'), 3)

    def test_reject_invalid(self):
        c = Calibration()
        with self.assertRaises(ValueError):
            self.record(c, 0, 5, 1, 3, 1, True)
        with self.assertRaises(ValueError):
            self.record(c, False, 5)
        with self.assertRaises(ValueError):
            self.record(c, 0, -1)
        with self.assertRaises(ValueError):
            self.record(c, 0, 5, q=7)
        with self.assertRaises(ValueError):
            self.record(c, 0, 5, answer=2)
        with self.assertRaises(ValueError):
            Filter(frozenset({(1,1,'C')}))

    def test_end_to_end_and_independent_streams(self):
        positive = [('D', 200, 1), ('C', 200, 2)]
        negative = [('O', 200, 0), ('C', 200, 0)]
        a = [positive]*6+[negative]*6
        model = Contiguous(a, a)
        for keys, expect in [([], 5), ([(5,4,'C')], 4)]:
            guard = Calibrated(model, Filter(frozenset(keys)))
            left, right = guard.stream(), guard.stream()
            left.issue(0, 'GET', 'G')
            left.finish(200)
            self.assertEqual(left.issue(1, 'GET', 'C'), expect)
            with self.assertRaises(ValueError):
                left.issue(2, 'GET', 'C')
            self.assertEqual(right.compare(1, 'GET', 'C'), (5,5,5))
