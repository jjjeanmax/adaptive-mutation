import unittest
from fractions import Fraction
from itertools import product

from phase_joint_paths406 import Kernel, m
from phase_line_marginals407 import Counts, Rules, Marginal, decisions
from test_phase_joint_paths406 import Toy, EDGES


def training():
    a, b = Counts(), Counts()
    for op, q, prev, n in [('G', 0, None, 2), ('C', 1, 'D', 25), ('G', 1, 'G', 5)]:
        for i in range(n):
            a.add(op, q, prev)
    b.add('G', 0, None)
    b.add('C', 2, 'D', adjacent=False)
    b.add('D', 3, 'C')
    return a, b


def enumerate_line(table, events, op):
    # Raw histories with rational weights. No merging, pruning by weight,
    # code duplication or use of the candidate implementation's rules.
    hypotheses = [([None, None], [None, None], Fraction(1))]
    for kind, x, code in events + [('query', op, None)]:
        result = []
        masses = [0, 0]
        for last, wait, weight in hypotheses:
            if kind == 'return':
                if wait[x] is not None:
                    prev, known = wait[x]
                    if code is None or known is None or code == known:
                        r, s = last.copy(), wait.copy()
                        r[x], s[x] = prev, None
                        result.append((r, s, weight))
                continue
            for lane in (0, 1):
                if wait[lane] is not None:
                    continue
                prev = last[lane]
                likelihood = Fraction(1+table[prev, x],
                                      sum(1+table[prev, y] for y in m.OPS))
                value = weight*likelihood/wait.count(None)
                masses[lane] += value
                s = wait.copy()
                s[lane] = x, code
                result.append((last, s, value))
        hypotheses = result
    return float(masses[0]/sum(masses))


class TestMarginal(unittest.TestCase):
    def setUp(self):
        self.a, self.b = training()
        self.rules = Rules(self.a, self.b)
        self.kernel = Kernel(Toy(), EDGES)

    def test_exact_marginals_and_permutation(self):
        for codes in product((200, 401, None), repeat=2):
            a, b = self.a.transitions, self.b.transitions
            left, right = (Marginal(self.kernel, self.rules) for _ in range(2))
            prefix = []
            for t, (kind, item, code) in enumerate((
                    ('issue', 'G', codes[0]), ('issue', 'D', codes[1]),
                    ('return', 0, None), ('return', 1, None),
                    ('issue', 'C', 200), ('issue', 'C', 200),
                    ('return', 1, 200), ('return', 0, 200),
                    ('issue', 'D', None), ('return', 1, 200),
                    ('issue', 'C', 401), ('issue', 'G', 200),
                    ('return', 0, 200), ('return', 1, 401),
                    ('issue', 'G', 200))):
                if kind == 'issue':
                    x, p = left.issue_at(t, 'GET', item)
                    y, q = right.issue_at(t, 'GET', item)
                    self.assertEqual(x, tuple(pair[::-1] for pair in y))
                    for r, s, tab in zip(p, q, (a+b, a, b)):
                        self.assertAlmostEqual(r+s, 1., places=12)
                        self.assertAlmostEqual(r, enumerate_line(tab, prefix, item), places=12)
                    left.observe(code)
                    right.observe(code)
                else:
                    left.returned(t, item, code)
                    right.returned(t, 1-item, code)
                prefix.append((kind, item, code))

    def test_tied_arms_and_conflicts(self):
        rank = (1, 2)
        self.assertEqual(decisions(rank, rank, (.95, .98, .93)), ((1, 0), rank))
        self.assertEqual(decisions(rank, (1, 0), (.04, .99, .3)), ((0, 2), rank))
        self.assertEqual(decisions(rank, rank, (.05, .01, .05)), ((0, 2), (0, 2)))
        self.assertEqual(decisions(rank, (0, 2), (.4, .5, .2)), (rank, (0, 2)))

    def test_operation_controls_and_missing_adjacency(self):
        self.assertEqual(self.b.transitions['D', 'C'], 0)
        self.assertEqual(self.rules.controls['G'], ((3, 3), (2, 2)))
        self.assertEqual(self.rules.controls['J'], ((63, 63), (63, 63)))
        self.assertEqual(self.rules.controls['C'], ((6, 6), (2, 2)))
        self.a.add('J', 0)
        self.assertEqual(self.rules.controls['J'], ((63, 63), (63, 63)))
        self.assertRaises(ValueError, self.a.add, 'G', True)
        self.assertRaises(ValueError, self.a.add, 'D', 6)
        self.assertRaises(ValueError, self.b.add, 'Z', 0)

    def test_pending_support(self):
        s = Marginal(self.kernel, self.rules)
        s.issue_at(0, 'GET', 'G')
        self.assertRaises(ValueError, s.issue_at, 1, 'GET', 'C')
        s.observe(401)
        s.returned(2, 0, 401)
        s.issue_at(3, 'GET', 'D')
        s.observe(200)
        s.issue_at(4, 'GET', 'G')
        s.observe(401)
        s.returned(5, 1, 401)
        x, p = s.issue_at(6, 'GET', 'C')
        self.assertEqual(p, (0., 0., 0.))
        self.assertTrue(all(not a and b for a, b in x))
        s.observe(None)
        self.assertRaises(ValueError, s.returned, 7, 0, 400)
