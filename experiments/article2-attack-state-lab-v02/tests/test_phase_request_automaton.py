import random
import unittest

import phase_request_automaton as a
import phase_request_marginal as m


def method(op):
    return 'GET' if op in 'GDCRX' else 'POST'


class TestCompiled(unittest.TestCase):
    def models(self):
        r = random.Random(349)
        examples = [[(r.choice('GCOH'), r.choice((200, 201, 404)), r.randrange(6))
                     for _ in range(41)] for i in range(9)]
        return a.Compiled(examples*13, examples[::-1]*12), examples

    def test_exact_and_fallback(self):
        model, data = self.models()
        rng = random.Random(9007)
        for i in range(7):
            left, right = model.stream(), model.base.stream()
            for j, (op, st, _) in enumerate(data[i]*4):
                if i == 6 and rng.randrange(3) == 1:
                    op = rng.choice(m.OPS)
                route = None if j % 63 == 0 else op
                if i == 1 and j in (20, 33):
                    st = None
                close = m.choices(method(op), op) if i % 2 == 0 else None
                self.assertEqual(left.issue(method(op), route), right.issue(method(op), route))
                left.finish(st, confirmed=close)
                right.finish(st, confirmed=close)
                self.assertEqual(left._history, right._history)

    def test_empty(self):
        row = a.Compiled([], []).stream()
        for op in m.OPS:
            self.assertEqual(row.issue(method(op), op), 63)
            row.finish(200)

    def test_distinct_source_leader(self):
        model = a.Compiled([[('G', 200, 1)]]*90, [[('G', 200, 0)]])
        self.assertEqual(model.stream().issue('GET', 'G'), 3)

    def test_start_signal(self):
        left = [[('D', 200, 0), ('D', 200, 1)]]*14
        stream = a.Compiled(left, []).stream()
        self.assertEqual(stream.issue('GET', 'D'), 1)
        stream.finish(200)
        self.assertEqual(stream.issue('GET', 'D'), 2)

    def test_depth_and_reentry(self):
        model, data = self.models()
        row = model.stream()
        for i in range(m.DEPTH+1):
            row.issue('GET', 'G')
            row.finish(200 if i else None)
            self.assertEqual(row.remaining, m.DEPTH-i)
        self.assertEqual(row.issue('POST', 'O'),
                         model.base._projection(m.OPEN, row._history))

    def test_irregular_input(self):
        row = a.Compiled([], []).stream()
        with self.assertRaises(ValueError):
            row.finish(None)
        with self.assertRaises(ValueError):
            row.issue('POST', 'C')
        row.issue('GET', None)
        with self.assertRaises(ValueError):
            row.issue('GET', 'G')
        with self.assertRaises(ValueError):
            row.finish(200, confirmed=m.OPEN)
        with self.assertRaises(ValueError):
            row.finish(99)
        row.finish(200, confirmed=m.choices('GET', 'D'))
        self.assertEqual(row.remaining, 0)

    def test_pooled_method_support(self):
        it = ([('C', 200, 5)] for _ in range(6))
        model = a.Compiled(it, [[('R', 200, 5)]]*6)
        self.assertEqual(model.stream().issue('GET', None), 32)
        self.assertEqual(model.stream().issue('GET', 'C'), 63)

    def test_unrelated_stream(self):
        model, data = self.models()
        left, right = model.stream(), model.stream()
        left.issue('POST', None)
        left.finish(None)
        self.assertEqual(right.remaining, 0)
        self.assertEqual(right.issue('GET', None), model.base.stream().issue('GET', None))
