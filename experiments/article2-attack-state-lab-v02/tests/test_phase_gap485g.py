import unittest

from phase_gap485g import Model, Lane, ROOT, RULES, transition, recover, weights
from phase_notice484 import Compiled
from phase_overlap484c import Early
from phase_scope467 import _fit, infer


def folds():
    lines = [[('G', 200, 0), ('O', 200, 0), ('L', 200, 0), ('C', 200, 0)],
             [('G', 200, 1), ('O', 401, 2), ('C', 401, 2), ('D', 404, 1)],
             [('D', 409, 0), ('G', 200, 1), ('C', 200, 3), ('H', 200, 4)]]
    return [lines, list(reversed(lines))]


class TestGap(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.lines = sum(folds(), [])
        cls.base = Compiled(folds())
        cls.model = Model(cls.base, cls.lines)

    def test_unknown_symbol_sums_before_normalizing(self):
        def kernel(v, op, k):
            return {'G': [('a', 1, .9)], 'L': [('b', 0, .1)]}.get(op, ())
        self.assertEqual(transition(kernel, ROOT, None, 200), (('a', 58), ('b', 6)))
        self.assertEqual(transition(kernel, ROOT, 'L', 200), (('b', 64),))

    def test_impossible_code_stays_unknown(self):
        a = Lane(self.model)
        a.request('C')
        a.completed(598)
        a.completed(200)
        a.completed(200)
        self.assertEqual(a.request('G')[-2:], (63, 63))

    def test_no_change_away_from_gap(self):
        a, b = Lane(self.model), Early(self.base)
        for op, history in [('G', []), ('C', [200]), ('H', [200, 409]),
                            ('L', [200]), ('D', []), ('O', [409]), ('G', [401, 200, 409])]:
            for code in history:
                a.completed(code)
                b.completed(code)
            v, ref = a.request(op), b.request(op)
            self.assertEqual(v[:4], ref)
            self.assertEqual(len(v[2:]), len(RULES))
            if len(history) < 2:
                self.assertEqual(v[4:], (ref[2],)*4)

    def test_order_and_control(self):
        a = Lane(self.model)
        a.request('G')
        a.completed(200)
        a.request('O')
        phase, direct = (_fit(self.lines, flag)[1] for flag in (False, True))
        first = transition(phase, ROOT, 'G', None)
        full = transition(phase, first, 'O', 401)
        count = transition(phase, first, 'O', None)
        plain = transition(direct, ROOT, 'O', 401)
        a.completed(401)
        for code in (200, 401, 200):
            a.completed(code)
            last = transition(phase, count, None, code)
            full = transition(phase, full, None, code)
            count = transition(phase, count, None, None)
            plain = transition(direct, plain, None, code)
            self.assertEqual((a.count, a.all_codes, a.direct), (count, full, plain))
        want = tuple(infer(options, weights(row), 'G', None)[1][0] for options, row in
                     ((phase, count), (phase, last), (phase, full), (direct, plain)))
        self.assertEqual(a.request('G')[4:], want)

    def test_count_hides_codes_last_forgets_older(self):
        answers = []
        for sequence in ((401, 401, 200), (200, 404, 200), (200, 200, 200)):
            a = Lane(self.model)
            a.request('O')
            for code in sequence:
                a.completed(code)
            answers.append(a.answers)
        self.assertTrue(all(v[:2] == answers[0][:2] for v in answers))

    def test_fresh_each_line(self):
        a, b = Lane(self.model), Lane(self.model)
        a.request('C')
        a.completed(200)
        a.completed(409)
        self.assertEqual(b.request('G'), Lane(self.model).request('G'))

    def test_reject_other_training(self):
        _, wrong = _fit([[('G', 200, 5)]], False)
        with self.assertRaises(ValueError):
            recover(self.base, wrong)

    def test_invalid_input(self):
        a = Lane(self.model)
        with self.assertRaises(ValueError):
            a.completed(200)
        a.request('G')
        for k in (None, '401', True, 600):
            with self.assertRaises(ValueError):
                a.completed(k)
        with self.assertRaises(ValueError):
            a.request('GG')


if __name__ == '__main__':
    unittest.main()
