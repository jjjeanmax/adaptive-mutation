from itertools import product, combinations, combinations_with_replacement
import unittest

from phase_basis410 import (Scope, Key, Span, Basis, Census, coverage, project,
                            SUPPORTED, UNSUPPORTED, UNCERTAIN)


S = Scope(Key(1, 2, 1, 3), 9, 20)


def point(x):
    return Span(x, x)


def grant(a, b, delay=1):
    return Basis(S, point(a), point(b), delay)


def batch(*entries):
    return Census(S, Span(0, 40), 2, entries, True, len(entries))


def brute(intervals, window):
    choices = [tuple((a, b) for a in range(g.start.first, g.start.last+1)
                     for b in range(g.stop.first, g.stop.last+1)) for g in intervals]
    result = 0
    for real in product(*choices):
        for instant in range(window.first, window.last+1):
            result |= 1 if any(a <= instant < b for a, b in real) else 2
    return result


class TemporalBasis(unittest.TestCase):
    def test_exact_envelope(self):
        points = list(range(5))
        spans = [Span(a, b) for a, b in combinations_with_replacement(points, 2)]
        choices = [Basis(S, x, y, 1) for x in spans for y in spans if x.last < y.first]
        n = 0
        for pair in combinations(choices, 2):
            for window in spans:
                self.assertEqual(coverage(S, window, 3, batch(*pair)), brute(pair, window))
                n += 1
        self.assertEqual(n, 8925)

    def test_cross_handoff(self):
        a, b = grant(1, 4), grant(4, 8)
        self.assertEqual(coverage(S, Span(2, 7), 3, batch(a, b)), SUPPORTED)
        self.assertEqual(coverage(S, Span(2, 7), 3, batch(b, a)), SUPPORTED)
        self.assertEqual(coverage(S, Span(2, 7), 3, batch(a, grant(5, 8))), UNCERTAIN)
        self.assertEqual(coverage(S, point(4), 3, batch(a, grant(5, 8))), UNSUPPORTED)
        self.assertEqual(coverage(S, point(8), 3, batch(a, b)), UNSUPPORTED)

    def test_advertised_gap(self):
        x = grant(1, 3)
        lost = batch(x, x)
        self.assertEqual(coverage(S, point(5), 3, lost), UNCERTAIN)
        self.assertEqual(coverage(S, point(2), 3, lost), SUPPORTED)
        self.assertEqual(coverage(S, point(5), 3, batch(x)._replace(exhaustive=False)), UNCERTAIN)
        self.assertEqual(coverage(S, point(2), 3, batch(x)._replace(expected=0)), UNCERTAIN)

    def test_future_noninterference(self):
        x = grant(1, 3)
        snap = batch(x)._replace(expected=2)
        for t in (3, 4, 80):
            for y in (grant(3, 9, t), grant(4, 5, t), grant(0, 8, t)):
                for p in (1, 2, 3, 4, 7):
                    self.assertEqual(coverage(S, point(p), 3, batch(x, y)),
                                     coverage(S, point(p), 3, snap))
        self.assertEqual(coverage(S, point(5), 4, batch(x, grant(3, 9, 3))), SUPPORTED)

    def test_mismatch_and_uncertain_clocks(self):
        g = grant(2, 5)
        for z in [S._replace(key=S.key._replace(attempt=5)), S._replace(resource=30),
                  S._replace(operation=10), S._replace(key=S.key._replace(worker=True))]:
            self.assertEqual(coverage(z, point(3), 4, batch(g)), UNCERTAIN)
            self.assertEqual(coverage(S, point(3), 4, batch(g._replace(scope=z))), UNCERTAIN)
        self.assertEqual(coverage(S, Span(3, 5), 4, batch(g)), UNCERTAIN)
        self.assertEqual(coverage(S, point(3), 4, batch(g._replace(start=Span(1, 4)))), UNCERTAIN)
        self.assertEqual(coverage(S, point(3), 4, batch(g._replace(stop=Span(2, 5)))), UNCERTAIN)
        self.assertEqual(coverage(S, point(3), 2, batch(g)), UNCERTAIN)
        self.assertEqual(coverage(S, point(3), 4, batch(g)._replace(covered=point(2))), UNCERTAIN)

    def test_open_world(self):
        for q in range(6):
            current = project(S, point(3), 4, batch(grant(2, 6)), 63, 1 << q)
            self.assertEqual(current.phases, 1 << q)
            self.assertFalse(current.automatic_defender_action_authorized)
            for s in (batch(), None, batch(grant(2, 6, 8))):
                self.assertEqual(project(S, point(3), 4, s, 63, 1 << q).phases, 63)
        self.assertEqual(project(S, point(3), 4, batch(grant(2, 6)), 9, 32).phases, 9)

    def test_bad_values(self):
        for stamp in (-1, 1.0, False, '1'):
            self.assertEqual(coverage(S, point(1), stamp, batch()), UNCERTAIN)
            self.assertEqual(coverage(S, point(stamp), 4, batch()), UNCERTAIN)
            self.assertEqual(coverage(S, point(1), 4, batch()._replace(expected=stamp)), UNCERTAIN)
        self.assertEqual(coverage(S, Span(1, 0), 4, batch()), UNCERTAIN)
        self.assertEqual(coverage(S, point(2), 4, batch(grant(3, 3))), UNCERTAIN)
        self.assertEqual(coverage(S, point(2), 4, batch(grant(2, 1))), UNCERTAIN)
