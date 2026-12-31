import unittest

from phase_consumer_missing import ALL, View
from phase_pinned_partition import Catalogue, prepare, immediate, accept


class PinnedTest(unittest.TestCase):
    def setUp(self):
        view = View((1, 2, 3), (2, 3, 5, 6), frozenset({1}), frozenset({2, 3, 6}))
        self.cat = Catalogue(view, ((10, (2, 3)), (11, (5, 6)), (12, (3, 2))))
        self.entry = (1, 2, 3, 10)

    def check(self, cat, entry, expected):
        self.assertEqual(immediate(cat, entry), expected)
        self.assertEqual(accept(prepare(cat), entry), expected)

    def test_pins(self):
        for pin, expected in ((10, 1), (12, 1), (11, 10)):
            self.check(self.cat, (1, 2, 3, pin), expected)

    def test_fallback(self):
        for pin in (None, 42, False, 10.0, -5, {}, '10'):
            self.check(self.cat, (1, 2, 3, pin), 11)

    def test_binding(self):
        for entry in ((True, 2, 3, 10), (9, 2, 3, 10), (1, 4, 3, 10), (1, 2, 8, 10),
                      [1, 2, 3, 10], (1, 2, 3), None):
            self.check(self.cat, entry, ALL)

    def test_invalid_parts(self):
        for parts in (None, (), ((10, (2, 3)),), ((10, (2, 3)), (10, (5, 6))),
                      ((10, (2,)), (11, (3, 5, 6))), ((10, (2, 3)), (11, (3, 5, 6))),
                      ((10, (2, 3)), (11, (5, 6, 8))), ((10, (2, 3)), (11, (5, 6, 6))),
                      ((10, (2, 3)), (False, (5, 6))), ((10, (2, 3)), (11, (5, [])))):
            self.check(Catalogue(self.cat.view, parts), self.entry, 11)

    def test_invalid_view(self):
        for cat in (None, Catalogue(None, None),
                    Catalogue(self.cat.view._replace(candidates=(2, 3, True)), None)):
            self.check(cat, self.entry, ALL)

    def test_incomplete_view(self):
        self.check(self.cat._replace(view=self.cat.view._replace(classes=None)), self.entry, 3)
        self.check(self.cat._replace(view=self.cat.view._replace(links=None)), self.entry, 5)

    def test_transverse(self):
        self.check(Catalogue(self.cat.view, ((10, (2, 5)), (11, (3, 6)))), self.entry, 9)
