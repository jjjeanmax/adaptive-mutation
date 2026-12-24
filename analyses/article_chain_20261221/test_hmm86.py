"""Check the passive baseline against small, fully enumerable examples."""
from itertools import product
import json
from math import exp, factorial
import unittest

import numpy as np

from hmm86 import HERE, METHODS, PROFILES, SYMBOLS, calls, fit, probabilities, windows


def example():
    x = np.zeros((3, len(SYMBOLS)), dtype=np.int64)
    x[:, 0] = [1, 0, 3]
    return x, fit([(x[:2], np.array([0, 1])), (x[2:], np.array([2]))])


class PoissonTests(unittest.TestCase):
    def test_exact_half_open_boundaries_and_symbol_count(self):
        j = len(SYMBOLS)-1
        x = windows([(0., j), (.19, j), (.2, 1), (.4, 2)], [.2, .4])
        self.assertEqual(x.shape, (2, j+1))
        self.assertEqual((x.sum(), x[0, j], x[1, 1]), (3, 2, 1))

    def test_smoothing_no_inter_run_transition(self):
        _, model = example()
        self.assertEqual(model['start_counts'], [1, 0, 1, 0, 0, 0])
        self.assertEqual(sum(map(sum, model['transition_counts'])), 1)
        self.assertEqual(model['transition'][0][1], 2/7)
        self.assertEqual(model['transition'][1][2], 1/6)
        self.assertEqual(model['empirical_initial_unused'][0], 2/8)
        self.assertEqual(model['independent_prior'][0], 2/9)
        self.assertEqual([row[0] for row in model['rates']], [1, .5, 2, 1, 1, 1])

    def test_forward_matches_complete_prefix_enumeration(self):
        x, model = example()
        predicted = probabilities(x, model, 'hmm')
        # Sum over all hidden paths with a fresh uniform prior each time.
        # Include Poisson factorials even though they cancel on normalization.
        for n in range(1, len(x)+1):
            mass = np.zeros(6)
            for path in product(range(6), repeat=n):
                weight = 1/6
                for t, q in enumerate(path):
                    if t:
                        weight *= model['transition'][path[t-1]][q]
                    for rate, value in zip(model['rates'][q], x[t]):
                        weight *= exp(-rate)*rate**int(value)/factorial(int(value))
                mass[path[-1]] += weight
            np.testing.assert_allclose(predicted[n-1], mass/mass.sum(), atol=1e-13)
            np.testing.assert_allclose(predicted[:n], probabilities(x[:n], model, 'hmm'))
        model['empirical_initial_unused'] = [0, 0, 0, 0, 0, 1]
        np.testing.assert_allclose(predicted, probabilities(x, model, 'hmm'))

    def test_no_memory_control_ignores_other_windows(self):
        x, model = example()
        scores = probabilities(x, model, 'independent')
        np.testing.assert_allclose(scores[::-1], probabilities(x[::-1], model, 'independent'))
        model['transition'] = np.eye(6).tolist()
        np.testing.assert_allclose(scores, probabilities(x, model, 'independent'))

    def test_argmax_and_threshold_on_empty_or_uncertain_windows(self):
        p = np.array([[.9, .1, 0., 0., 0., 0.], [.5, .5, 0., 0., 0., 0.],
                      [.1, .9, 0., 0., 0., 0.]])
        valid = np.array([True, True, False])
        self.assertEqual(calls(p, valid, .9).tolist(), [0, 6, 6])
        self.assertEqual(calls(p, valid, None).tolist(), [0, 0, 1])

    def test_published_denominators(self):
        report = json.loads((HERE/'hmm86.json').read_bytes())
        self.assertEqual(sum(report['model']['class_counts']), 36*120)
        self.assertEqual(sum(map(sum, report['model']['transition_counts'])), 36*119)
        for name in METHODS:
            self.assertEqual(sum(report['validation'][name]['support']), 36*120)
            for profile in ('r05', *PROFILES):
                n = 36 if profile == 'r05' else 72
                group = report[profile]
                result, forced = (group['methods'][name+suffix] for suffix in ('', '_max'))
                self.assertEqual(result['S0']['n'], n*20)
                self.assertEqual(result['all']['n'], n*120)
                self.assertEqual(forced['all']['ambiguous'], 0)
                self.assertGreaterEqual(result['all']['ambiguous'], group['empty'])
                self.assertEqual(result['all']['ambiguous'], result['transitions']['unknown_calls'])
                self.assertEqual(result['all']['ece'], forced['all']['ece'])
                self.assertEqual(result['transitions']['transitions'], forced['transitions']['transitions'])


if __name__ == '__main__':
    unittest.main()
