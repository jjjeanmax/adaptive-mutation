import unittest

from phase_request_contiguous import Contiguous


class ContiguousTest(unittest.TestCase):
    def test_strictly_longer_support(self):
        positive = [('D', 200, 1), ('C', 200, 2)]
        negative = [('O', 200, 0), ('C', 200, 0)]
        a = [positive]*6+[negative]*6
        model = Contiguous(a, a)
        for compare in (True, False):
            s = model.stream()
            s.issue(0, 'GET', 'G')
            s.finish(200)
            result = s.compare(1, 'GET', 'C') if compare else s.issue(1, 'GET', 'C')
            self.assertEqual(result, (5, 4, 4) if compare else 4)

    def test_first_after_gap_and_no_evidence_across_gap(self):
        a = [[('R',200,1), ('G',200,1), ('C',200,2)]]*6
        b = [[('O',200,0), ('G',200,0), ('C',200,0)]]*6
        model = Contiguous(a+b, a+b)
        s = model.stream()
        s.issue(0, 'GET', 'D')
        s.finish(200)
        self.assertEqual(s.compare(2, 'GET', 'C'), (5, 4, 5))
        s = model.stream()
        s.issue(0, 'GET', 'D')
        s.finish(200)
        s.issue(1, 'GET', 'G')
        s.finish(200)
        self.assertEqual(s.compare(2, 'GET', 'C'), (5, 4, 4))

    def test_singleton_cannot_be_replaced(self):
        a = [[('R',200,1), ('C',200,2)]]*6
        b = [[('O',200,0), ('C',200,0)]]*140
        s = Contiguous(a+b, a+b).stream()
        s.issue(0, 'GET', 'D')
        s.finish(200)
        self.assertEqual(s.compare(1, 'GET', 'C'), (1, 5, 1))

    def test_invalid_transitions_leave_stream_reusable(self):
        s = Contiguous([], []).stream()
        with self.assertRaises(ValueError):
            s.issue(-1, 'GET', None)
        self.assertEqual(s.issue(0, 'GET', None), 63)
        with self.assertRaises(ValueError):
            s.compare(1, 'GET', None)
        with self.assertRaises(ValueError):
            s.finish(1)
        s.finish(200)
        self.assertEqual(s.compare(1, 'POST', 'O'), (63, 63, 63))
