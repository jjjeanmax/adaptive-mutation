import unittest

import phase_request_marginal as m
import phase_request_pooled as pooled


class PartialHistory(unittest.TestCase):
    def test_mask_and_sources(self):
        a = [[('C', 200, 0)]] * 100
        b = [[('C', 200, 3)]]
        self.assertEqual(m.Marginal(a, b).stream().issue('GET','C'), 9)
        self.assertEqual(m.Marginal(a, []).stream().issue('GET','C'), 1)
        self.assertEqual(m.Marginal(a[:11], []).stream().issue('GET','C'), 63)
        self.assertEqual(m.Marginal(a, b).stream().issue('GET','R'), 63)

    def test_no_start_across_streams(self):
        a = [[('O', 200, 2), ('C', 200, 3)]]*16 + [[('C', 200, 0)]]*16
        model = m.Marginal(a, [])
        s = model.stream()
        self.assertEqual(s.issue('POST',None), 4)
        s.finish(200, confirmed=m.OPEN)
        self.assertEqual(s.issue('GET','C'), 8)
        self.assertEqual(model.stream().issue('GET','C'), 1)

    def test_unknown_type_is_not_a_label(self):
        rows = [[('C', 200, 0)]]*90 + [[('R', 200, 5)]]*10 + [[('O', 200, 2)]]*90
        model = m.Marginal(rows, [])
        self.assertEqual(model.stream().issue('GET',None), 33)
        self.assertEqual(model.stream().issue('POST',None), 4)

    def test_marginalization_differs_from_worst_case(self):
        rows = [[('C', 200, 0), ('G', 200, 0)]]*240
        rows += [[('C', 401, 3), ('G', 200, 1)]]*12
        model = m.Marginal(rows, [])
        for status, expected in [(None, 1), (200, 1), (401, 2)]:
            s = model.stream()
            s.issue('GET','C')
            s.finish(status)
            self.assertEqual(s.issue('GET','G'), expected)

    def test_full_alignment(self):
        stream = [('GDCOHJRX'[i%8], 200 if i%3 else 404, i%6) for i in range(90)]
        train = [stream]*12
        a, b = pooled.fit(train).stream(), m.Marginal(train, []).stream()
        for op, status, _ in stream + list(reversed(stream)):
            self.assertEqual(a.issue(op), b.issue('GET' if op in 'GDCRX' else 'POST', op))
            a.finish(status)
            b.finish(status)

    def test_confirmed_previous_only(self):
        rows = [[('J', 200, 4), ('D', 200, 0)]]*12
        rows += [[('O', 200, 2), ('D', 200, 1)]]*12
        model = m.Marginal(rows, [])
        for mask, expected in [(None, 3), (m.OPEN, 2), (m.POST ^ m.OPEN, 1)]:
            lane = model.stream()
            self.assertEqual(lane.issue('POST',None), 20)
            lane.finish(None, confirmed=mask)
            self.assertEqual(lane.issue('GET','D'), expected)

    def test_order_and_invalid_input(self):
        s = m.Marginal([], []).stream()
        for method, op in [('OTHER',None),('GET','J'),('POST','C'),('GET',True)]:
            with self.assertRaises(ValueError):
                s.issue(method, op)
        with self.assertRaises(ValueError):
            s.finish(200)
        s.issue('POST','O')
        with self.assertRaises(ValueError):
            s.issue('GET','G')
        for bad in (0, True, m.GET, m.POST, -1):
            with self.assertRaises(ValueError):
                s.finish(200,confirmed=bad)
        with self.assertRaises(ValueError):
            s.finish(False)
        s.finish(200)

    def test_bad_labels(self):
        for label in (-1, 6, True, None):
            with self.assertRaises(ValueError):
                m.Marginal([[('O', 200, label)]], [])

    def test_independent_lanes(self):
        rows = [[('C', 200, 3), ('G', 200, 0)], [('R', 200, 5), ('G', 200, 1)]]*12
        model = m.Marginal(rows, [])
        a, b = model.stream(), model.stream()
        a.issue('GET','C')
        b.issue('GET','R')
        b.finish(None)
        a.finish(200)
        self.assertEqual(b.issue('GET','G'), 2)
        self.assertEqual(a.issue('GET','G'), 1)
