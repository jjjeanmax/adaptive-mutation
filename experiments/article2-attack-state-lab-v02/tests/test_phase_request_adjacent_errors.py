import unittest

from phase_request_adjacent_errors import Errors, Stream


class Source:
    def issue(self, i, method, op):
        return 1 if op != 'D' else 2

    def finish(self, status, *, confirmed=None):
        pass


class AdjacentTest(unittest.TestCase):
    def make(self):
        e = Errors()
        e.observe_transition(('C', 409, 1), 'D', 2, 0)
        e.observe_transition(('C', 409, 4), 'D', 2, 3)
        e.observe_transition(('C', 401, 1), 'D', 2, 4)
        return e

    def test_exact_status_and_prior_mask(self):
        e = self.make()
        s = Stream(Source(), e.freeze())
        s.issue(0, 'GET', 'C')
        s.finish(409)
        self.assertEqual(s.compare(1, 'GET', 'D'), (2, 27, 11, 3))

    def test_gaps_and_unknowns(self):
        for op, status, number in [('C', 409, 2), ('C', None, 1), (None, 409, 1)]:
            s = Stream(Source(), self.make().freeze())
            s.issue(0, 'GET', op)
            s.finish(status)
            self.assertEqual(s.compare(number, 'GET', 'D'), (2,)*4)

    def test_no_feedback(self):
        e = self.make()
        e.observe_transition(('D', 200, 2), 'C', 1, 5)
        s = Stream(Source(), e.freeze())
        s.issue(0, 'GET', 'C')
        s.finish(409)
        self.assertEqual(s.issue(1, 'GET', 'D'), 3)
        s.finish(200)
        self.assertEqual(s.issue(2, 'GET', 'C'), 33)

    def test_repeated_and_conflicting_evidence(self):
        e = self.make()
        t = e.freeze()
        for _ in range(3):
            e.observe_transition(('C', 409, 1), 'D', 2, 5)
        self.assertEqual(t[-1][2,'D','C',409,1], 1)
        self.assertEqual(e.freeze()[-1][2,'D','C',409,1], 33)
        with self.assertRaises(TypeError):
            t[-1][2,'D','C',409,1] = 8

    def test_invalid_training(self):
        for previous, answer, truth in [(('C', 99, 1), 2, 1),
                                       (('C', 200, 0), 2, 1),
                                       (None, 0, 0), (None, 1, False)]:
            with self.assertRaises(ValueError):
                self.make().observe_transition(previous,'D',answer,truth)
