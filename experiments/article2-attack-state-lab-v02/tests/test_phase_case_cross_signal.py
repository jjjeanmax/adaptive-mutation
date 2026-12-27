import unittest

from phase_case_cross_signal import CrossSignal, choose
from phase_case_resolution import BOTH, vote


class CrossTests(unittest.TestCase):
    def setUp(self):
        self.model = CrossSignal()
        self.base = vote(0, 20)
        self.a = (((("alert",), ("x",)), ("y",), ""),)
        self.b = (((("alert",), ("y",)), ("z",), ""),)

    def test_population_cut_and_ties(self):
        self.assertEqual(choose(self.base, 7, [(1, 2, 2)]).status, "none")
        self.assertEqual(choose(self.base, 16, [(0, 1, 2), (1, 2, 2)]).status, "tie")
        a = choose(self.base, 16, [(0, 2, 2), (1, 2, 2)])
        self.assertEqual(a.fields, (0, 1))
        self.assertEqual(a.counts, (2, 2))
        self.assertEqual(a.answer.hits * 5, a.answer.total)

    def test_same_signal_never_contributes_or_crosses_orgs(self):
        for i in range(20):
            self.model.receive(i, 2, ("sig",), self.a, True)
            self.model.receive(i, 1, ("sig",), self.b, False)
            self.model.receive(i, 1, ("own",), self.a, True)
        result = self.model.observe(21, 1, ("own",), self.a, self.base, complete=True)
        self.assertEqual(result.status, "none")
        self.assertEqual(result.answer, self.base)

    def test_one_vote_per_case_and_delayed_appearance(self):
        for i in range(8):
            self.model.receive(i, 1, ("sig",), self.a * 4 if i < 2 else self.b, True)
        with self.assertRaises(ValueError):
            self.model.observe(7, 1, ("own",), self.a, self.base, complete=True)
        r = self.model.observe(8, 1, ("own",), self.a, self.base, complete=True)
        self.assertEqual(r.counts, (2, 2))
        self.assertEqual(r.answer.stable, BOTH)
        for complete in (False, None, 1):
            self.assertEqual(self.model.observe(9, 1, ("own",), self.a, self.base,
                                                complete=complete).answer, self.base)
        with self.assertRaises(ValueError):
            self.model.receive(8, 1, ("sig",), self.a, True)

    def test_minimum_stable_and_empty(self):
        self.assertEqual(choose(self.base, 80, [(1, 20, 20)]).answer.stable, 2)
        self.assertEqual(choose(self.base, 80, [(1, 19, 19)]).answer.stable, BOTH)
        self.assertEqual(choose(self.base, 0, []).answer.stable, 1)
