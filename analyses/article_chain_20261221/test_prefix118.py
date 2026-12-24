"""All 4-block subsequences, including interior changes and missing packets."""
import itertools
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[2] /
                       'experiments/article2-attack-state-lab-v02'))
from phase_product_prefix import Prefix, Invocation, POSSIBLE
from verify_calls118 import DATA, WIDTHS, ROLES, products


class PrefixTest(unittest.TestCase):
    key = Invocation('session', 'task', 1, 'call')

    def test_histories(self):
        for width in WIDTHS:
            cases = [(role, [products(width, role if i >= onset else 0)
                             for i in range(1, 5)])
                     for role in ROLES for onset in range(1, 5)]
            for (_, seq), mask in itertools.product(cases, range(16)):
                state = Prefix(self.key, width)
                history = {}
                for i, out in enumerate(seq):
                    if (mask >> i) & 1:
                        history[i] = out
                        answer = state.update(self.key, i+1, DATA, out)
                        gold = tuple(sorted({r for r, trace in cases
                                             if all(trace[k] == v for k,v in history.items())}))
                        self.assertEqual(answer.early, gold)
                        self.assertEqual(answer.full, gold if len(history) == 4 else POSSIBLE)

    def test_last_block_missing(self):
        state = Prefix(self.key, 0)
        for i in (1, 2, 3):
            self.assertEqual(state.update(self.key, i, DATA, ['04']).early, POSSIBLE)

    def test_other_call(self):
        state = Prefix(self.key, 4)
        hit = state.update(self.key, 1, DATA, products(4, 5))
        self.assertEqual(hit.early, (5,))
        for key in (None, self.key._replace(serial=True), self.key._replace(call='other')):
            self.assertEqual(state.update(key, 2, DATA, ['04']).early, POSSIBLE)
            self.assertEqual(state.read(self.key), hit)

    def test_contradiction_or_bad_input(self):
        for i, out in ((1, ['04']), (2, ['04']), (3, ['ff']), (3, products(0, 5)),
                       (2, [None]), (2, products(4, 0)), (True, ['04']), (5, ['04'])):
            state = Prefix(self.key, 0)
            state.update(self.key, 1, DATA, products(0, 3))
            self.assertEqual(state.update(self.key, i, DATA, out).early, POSSIBLE)
            self.assertTrue(state.fault)
            self.assertEqual(state.update(self.key, 4, DATA, products(0, 3)).early, POSSIBLE)

    def test_scope_and_blank(self):
        for width in (True, 4.0, -1):
            with self.assertRaises(ValueError):
                Prefix(self.key, width)
        self.assertEqual(Prefix(self.key, 4).read(self.key).early, POSSIBLE)


if __name__ == '__main__':
    unittest.main()
