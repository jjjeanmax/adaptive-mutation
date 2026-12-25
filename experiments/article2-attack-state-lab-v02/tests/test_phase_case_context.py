import itertools
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
import phase_case_context as pc


def event(signal, *objects):
    return pc.Observation((signal,), frozenset(objects))


A = event('one', ('user', 'x'))
B = event('two', ('user', 'x'))
C = event('one', ('file', 'x'))


class CaseContextTests(unittest.TestCase):
    def test_equal_times(self):
        for batch in itertools.permutations((A, B, C)):
            h = pc.History()
            self.assertEqual(h.observe(0, batch), (1, 1, 1))
            self.assertEqual(h.observe(1, [A, B, C]), (3, 3, 2))

    def test_organization_scope(self):
        h = pc.History()
        h.observe(10, [A])
        self.assertEqual(pc.History().observe(11, [A]), (1,))
        self.assertEqual(h.observe(11, [A, B, C, event('one')]), (2, 3, 1, 0))

    def test_partial_match(self):
        h = pc.History()
        h.observe(0, [A, event('two', ('file', 'x'))])
        self.assertEqual(h.observe(1, [event('one', ('user', 'x'), ('file', 'x'))]), (3,))

    def test_delayed_strict(self):
        h = pc.History(10)
        h.observe(0, [A])
        self.assertEqual(h.observe(10, [B]), (1,))
        self.assertEqual(h.observe(11, [A]), (2,))
        self.assertEqual(h.observe(21, [A]), (3,))

    def test_whole_update_loss(self):
        for rows in itertools.product((A, B, C), repeat=3):
            for target in (A, B, C, event('x')):
                clean = pc.History()
                clean.observe(0, rows)
                want = clean.observe(1, [target])[0]
                for bits in range(8):
                    h = pc.History()
                    skip = [i for i in range(3) if bits & 1 << i]
                    self.assertEqual(h.observe(0, rows, omit=skip), (1, 1, 1))
                    code = h.observe(1, [target])[0]
                    self.assertIn(want, pc.compatible(code, False))

    def test_bad_rows_do_not_advance(self):
        h = pc.History()
        h.observe(5, [A])
        for t in (4, 5, True, 6.0):
            with self.assertRaises(ValueError):
                h.observe(t, [A])
        with self.assertRaises(ValueError):
            h.observe(6, [A], omit=(2,))
        with self.assertRaises(ValueError):
            h.observe(6, [None])
        self.assertEqual(h.observe(6, [A]), (2,))

    def test_exact_cuts(self):
        for i in range(21):
            self.assertEqual(pc.verdict(i, 20), 1 if i <= 1 else 2 if i >= 19 else 3)
        for args in ((0, 0), (3, 1), (-1, 1), (False, 1), (0.5, 1)):
            self.assertEqual(pc.verdict(*args), 3)

    def test_guard(self):
        rates = {0: (2, 2), 1: (0, 1), 2: (1, 1), 3: (0, 1)}
        self.assertEqual(pc.guarded(1, rates, complete=True), 1)
        self.assertEqual(pc.guarded(1, rates, complete=False), 3)
        self.assertEqual(pc.guarded(0, rates, complete=False), 2)
        self.assertEqual(pc.guarded(3, rates, complete=False), 1)
        self.assertEqual(pc.guarded(3, {}, complete=False), 3)
        self.assertEqual(pc.guarded(None, rates, complete=False), 3)
