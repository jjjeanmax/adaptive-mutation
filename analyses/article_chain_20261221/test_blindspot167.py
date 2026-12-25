"""Synthetic tests for offline bounds only. No archived inputs required."""
from itertools import product
import unittest

import blindspot167 as b
from phase_request_history import Query
from phase_request_recovery import Tail
from phase_request_series import Intake, Link


def item(j, host, obj, method='GET', key='a'):
    return Intake(Query(str(j), key, obj, method), host)


def certificate(calls):
    upper, tail = b.Bound(), Tail()
    for c in calls:
        upper, tail = upper.append(c), tail.append(c)
    return b.certificate([tail], [upper])


class TestBound(unittest.TestCase):
    def setUp(self):
        self.hidden = item(0, None, 2)
        self.suffix = [item(j, j % 2, j) for j in range(1, 5)]

    def test_saturated_pairs_and_unknown_host_limit(self):
        self.assertEqual(certificate([self.hidden, *self.suffix]), 2)
        self.assertEqual(certificate([self.hidden, *self.suffix[:-1]]), 0)
        self.assertEqual(certificate([self.hidden, self.hidden, *self.suffix]), 0)
        self.assertEqual(certificate([item(8, 2, 0), self.hidden, *self.suffix]), 0)
        self.assertEqual(certificate([item(8, 2, 0), item(9, 0, 0, 'POST'),
                                      self.hidden, *self.suffix]), 2)

    def test_transition_and_underlying_bounds(self):
        calls = [self.hidden, *self.suffix]
        post = item(5, 1, 0, 'POST')
        self.assertEqual(certificate([*calls, post, post]), 4)
        self.assertEqual(certificate([*calls, item(5, 0, 0, 'POST')]), 0)
        self.assertEqual(certificate([*calls, post, item(6, 1, 1, 'POST')]), 0)
        self.assertEqual(certificate([*calls, post, self.hidden, post]), 0)

    def test_all_short_completions_covered(self):
        obs = [item(0, 2, 2), self.hidden, item(2, 0, 1), self.hidden, item(4, 1, 1)]
        for a, b1 in product(product(range(4), ('GET', 'POST')), repeat=2):
            upper = b.Bound()
            actual = set()
            fill = iter([a, b1])
            for c in obs:
                upper = upper.append(c)
                h, m = next(fill) if c.service is None else (c.service, c.query.method)
                if m == 'POST':
                    actual.clear()
                else:
                    actual.add(h)
                self.assertLessEqual(len(actual), upper.maximum())

    def test_tied_rotation_and_permutation(self):
        group = [(0, item(0, 9, 0), Link('0', 'b')),
                 (1, item(1, 2, 1), Link('1', 'a')),
                 (2, item(2, 0, 2, key='b'), Link('2', 'b'))]
        paths = {}
        b.close(paths, group, {0})
        reversed_paths = {}
        b.close(reversed_paths, group[::-1], {0})
        self.assertEqual(paths, reversed_paths)
        self.assertEqual(paths, {'b': frozenset([b.Bound(frozenset({0, 2}), 1)])})

    def test_substitutions_ignore_hidden_values(self):
        for method, policy in product(('GET', 'POST'), ('unique', 'common', 'minimum', 'maximum')):
            def visible(host):
                g = [(0, item(0, 1, 2), Link('0', 'a')),
                     (1, item(1, host, 3), Link('1', 'a'))]
                return list(b.substitutions([(1, g)], {1}, method, policy))
            self.assertEqual(visible(1), visible(99))


if __name__ == '__main__':
    unittest.main()
