"""Exhaustive checks against replay of complete edit selections."""
from itertools import product
import unittest

from phase_request_necessity import (
    BOTH, CHANGED, SAME, Choice, Decisions, Edit, approvals, estimate,
)


def replay(base, log, include):
    scores = list(base)
    for edit, yes in zip(log, include, strict=True):
        if yes:
            scores[edit.card] += edit.delta
    return min(range(len(base)), key=lambda i: (-scores[i], i))


class NecessityTests(unittest.TestCase):
    def test_exhaustive_missing_decisions(self):
        # All priority vectors and all ordered logs in this small domain.
        # Replay actual subsets. No interval or dominance logic in the oracle.
        values = (-1, 0, 1)
        total = 0
        for size, limit in ((1, 3), (2, 3), (3, 2)):
            edits = tuple(product(range(size), values))
            for base in product(values, repeat=size):
                for length in range(limit + 1):
                    for changes in product(edits, repeat=length):
                        log = tuple(Edit(i, *entry) for i, entry in enumerate(changes))
                        c = Choice(base, log)
                        actual = replay(base, log, (True,) * length)
                        outcomes = {
                            subset: SAME if replay(base, log, subset) == actual else CHANGED
                            for subset in product((False, True), repeat=length)
                        }
                        for states in product((None, False, True), repeat=length):
                            d = Decisions(c, tuple((e, states[e.serial]) for e in reversed(log)
                                                   if states[e.serial] is not None))
                            options = [(False, True) if s is None else (s,) for s in states]
                            expected = 0
                            for subset in product(*options):
                                expected |= outcomes[subset]
                            denied = outcomes[tuple(s is True for s in states)]
                            complete = BOTH if None in states else expected
                            self.assertEqual(estimate(c, d), expected, d)
                            self.assertEqual(estimate(c, d, missing_denied=True), denied, d)
                            self.assertEqual(estimate(c, d, complete_only=True), complete, d)
                            total += 1
        self.assertEqual(total, sum(3**size * (9*size)**length
                                    for size, limit in ((1, 3), (2, 3), (3, 2))
                                    for length in range(limit + 1)))

    def test_ties_at_both_ends(self):
        # An absent positive edit can break a tie in favour of a later card.
        c = Choice((2, 2), (Edit(0, 1, 1),))
        self.assertEqual(estimate(c, Decisions(c, ())), BOTH)
        self.assertEqual(estimate(c, Decisions(c, ((c.edits[0], False),))), CHANGED)
        # An earlier card wins the tie even if the negative edit is applied.
        c = Choice((3, 2), (Edit(0, 0, -1),))
        self.assertEqual(estimate(c, Decisions(c, ())), SAME)

    def test_repeated_card_and_very_large_scores(self):
        big = 10**120
        c = Choice((-big, -big, -big), (Edit(0, 2, big), Edit(1, 2, -big),
                                       Edit(2, 1, 1), Edit(3, 0, 0)))
        d = Decisions(c, ((c.edits[2], False), (c.edits[0], True)))
        self.assertEqual(approvals(c, d), [True, None, False, None])
        self.assertEqual(estimate(c, d), CHANGED)
        self.assertEqual(estimate(c, d, complete_only=True), BOTH)

    def test_empty_log_and_no_approvals(self):
        c = Choice((0,), ())
        d = Decisions(c, ())
        self.assertEqual(approvals(c, d), [])
        self.assertEqual(estimate(c, d, complete_only=True), SAME)
        c = Choice((1, 0), (Edit(0, 1, 0),))
        d = Decisions(c, ())
        self.assertEqual(approvals(c, d), [None])
        self.assertEqual(estimate(c, d), SAME)
        self.assertEqual(estimate(c, d, complete_only=True, missing_denied=True), BOTH)

    def test_choice_rejects_bad_types_gaps_and_out_of_bounds(self):
        class IntLike(int):
            pass

        class LikeEdit(Edit):
            pass

        for base in (None, (), [0], (False,), (1.0,), (IntLike(1),), ("0",)):
            with self.subTest(base=base), self.assertRaises(ValueError):
                Choice(base, ())
        good = Edit(0, 0, 1)
        for log in (None, [good], ((0, 0, 1),), (LikeEdit(0, 0, 1),),
                    (good, good), (good, Edit(2, 0, 1)), (Edit(1, 0, 1),),
                    (Edit(-1, 0, 1),), (Edit(0, -1, 1),), (Edit(0, 2, 1),),
                    (Edit(False, 0, 1),), (Edit(0, True, 1),), (Edit(0, 0, False),),
                    (Edit(0.0, 0, 1),), (Edit(0, 0.0, 1),), (Edit(0, 0, 1.0),)):
            with self.subTest(log=log), self.assertRaises(ValueError):
                Choice((7, 0), log)

    def test_foreign_choice_and_duplicate_decisions(self):
        e = Edit(0, 1, 2)
        c = Choice((1, 0), (e,))
        clone = Choice(c.base, c.edits)
        self.assertIsNot(c, clone)
        self.assertNotEqual(c, clone)
        accepted = Decisions(c, ((Edit(*e), True),))
        self.assertEqual(estimate(c, accepted), SAME)
        for bad in (Decisions(clone, accepted.entries), Decisions(c, accepted.entries * 2),
                    Decisions(c, ((e, True), (e, False)))):
            self.assertInvalid(c, bad)

    def assertInvalid(self, c, d):
        self.assertIsNone(approvals(c, d))
        for complete, denied in product((False, True), repeat=2):
            self.assertEqual(estimate(c, d, complete_only=complete, missing_denied=denied), BOTH)

    def test_bad_rows_are_not_treated_as_missing(self):
        e = Edit(0, 1, 1)
        c = Choice((5, 0), (e,))
        self.assertEqual(estimate(c, Decisions(c, ())), SAME)
        for batch in (None, (c, ()), Decisions(c, None), Decisions(c, [])):
            self.assertInvalid(c, batch)
        self.assertInvalid(None, Decisions(None, ()))
        for row in (None, (e,), (e, False, False), [e, True], (e, None), (e, 0), (e, 1),
                    (tuple(e), True), (Edit(False, 1, 1), False), (Edit(0, True, 1), False),
                    (Edit(0, 1, True), False), (Edit(0, 1, 1.0), False), (Edit(1, 1, 1), True),
                    (Edit(-1, 1, 1), False), (Edit(0, 0, 1), True), (Edit(0, 1, -1), True)):
            with self.subTest(row=row):
                self.assertInvalid(c, Decisions(c, (row,)))


if __name__ == "__main__":
    unittest.main()
