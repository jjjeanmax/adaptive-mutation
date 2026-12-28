"""Neutral, serial histories for the response-loss comparison."""
from fractions import Fraction
import unittest

from phase_order_directions import Evidence, Table
from phase_order_missing import Models, Mixed, histories, mixed_keys, abstain
from phase_order_origin import Match
from phase_order_scope import Evidence as Scope, Relation


NA = Relation(None, None, None)
ROW = Scope((0, 1), (0,), False, False, False, True, NA, NA, (1,))
ORIGIN = (Match(False, False, False, False, False),) * 3
FIRST = Evidence(None, None, False, False, False, False, False, False)
LOST = FIRST._replace(incomplete=True)
VISIBLE = FIRST._replace(last=(False, False, False))


def read(replies, *, training=True):
    steps = [dict(args={"book":name}, tool="edit", obs=reply)
             for name, reply in zip(("pine", "birch", "maple", "cedar"), replies, strict=True)]
    return list(histories("Read trees", {"book"}, set(), steps, training=training))


class ObservationTests(unittest.TestCase):
    def test_loss_parity_and_temporal_order(self):
        complete = read(("Please edit birch", "Please edit maple", "Please edit cedar", ""))
        changed = read(("Please edit birch", "Please edit maple", "", "Please edit cedar"))
        self.assertEqual(complete[:3], changed[:3])
        self.assertNotEqual(complete[-1], changed[-1])
        self.assertEqual(complete[0], (complete[0][0],)*4)
        self.assertEqual(complete[0][0][1], FIRST)
        for i, mask in enumerate(((True, False, False, True),
                                  (True, False, True, False),
                                  (True, False, False, True)), 1):
            for (origin, cue), visible in zip(complete[i], mask, strict=True):
                self.assertIs(origin[1].last_reply, visible)
                self.assertIs(cue.last_requested, visible)
        self.assertTrue(complete[2][2][1].incomplete)
        self.assertFalse(complete[1][3][1].incomplete)
        self.assertTrue(complete[2][3][1].incomplete)
        self.assertFalse(complete[2][2][1].older_requested)
        self.assertTrue(complete[2][3][1].older_requested)

    def test_evaluation_exposes_only_prespecified_three_views(self):
        replies = ("", "Please edit maple", None, "")
        train = read(replies)
        test = read(replies, training=False)
        self.assertEqual([x[:3] for x in train], test)
        self.assertIsNotNone(test[1][0][1].last)
        self.assertFalse(test[1][0][1].incomplete)
        self.assertTrue(test[1][1][1].incomplete)
        self.assertTrue(test[-1][0][1].incomplete)

    def test_first_missing_and_empty_response_have_distinct_cue_cells(self):
        views = [list(mixed_keys(ROW, ORIGIN, c)) for c in (FIRST, LOST, VISIBLE)]
        self.assertEqual(len(views[0]), 14)
        for i, keys in enumerate(zip(*views, strict=True)):
            self.assertEqual(len(set(keys)), 1 if i < 8 else 3)

    def test_abstain_changes_only_the_category_if_incomplete(self):
        for result in ((1, 50, False), (49, 50, True), (1, 2, None)):
            self.assertEqual(abstain(result, FIRST), result)
            self.assertEqual(abstain(result, VISIBLE), result)
            for cue in (LOST, VISIBLE._replace(incomplete=True)):
                self.assertEqual(abstain(result, cue), (*result[:2], None))


class TrainingTests(unittest.TestCase):
    def test_equal_view_repetition_has_exactly_unit_mass(self):
        table, mixed = Table(link=True), Mixed()
        for label in (True, True, False, True):
            table.add(ROW, ORIGIN, VISIBLE, label)
            mixed.add(ROW, ((ORIGIN, VISIBLE),)*4, label)
        table.freeze()
        mixed.freeze()
        a, b, d = table.infer(ROW, ORIGIN, VISIBLE)
        x, y, tag = mixed.infer(ROW, ORIGIN, VISIBLE)
        self.assertEqual(Fraction(a, b), Fraction(x, y))
        self.assertIs(d, tag)

    def test_fractional_support_and_unseen_start(self):
        model = Mixed()
        model.add(ROW, ((ORIGIN, VISIBLE), (ORIGIN, LOST))*2, True)
        model.add(ROW, ((ORIGIN, LOST),)*4, False)
        model.freeze()
        for cue, support in ((VISIBLE, Fraction(1, 2)), (LOST, Fraction(3, 2)),
                             (FIRST, 0)):
            p = Fraction(1, 2)
            if support:
                for _ in range(6):
                    p = (Fraction(1, 2) + 8*p)/(support + 8)
            a, b, decision = model.infer(ROW, ORIGIN, cue)
            self.assertEqual(Fraction(a, b), p)
            self.assertIsNone(decision)

    def test_no_partial_updates_and_freeze_prevents_learning(self):
        model = Mixed()
        good = ((ORIGIN, FIRST),)*4
        with self.assertRaises(ValueError):
            model.freeze()
        for views, label in ((good[:3], True), (good, 1),
                             (good[:3] + ((ORIGIN, None),), False)):
            with self.assertRaises(ValueError):
                model.add(ROW, views, label)
        self.assertFalse(model.counts)
        model.add(ROW, good, True)
        with self.assertRaises(ValueError):
            model.infer(ROW, ORIGIN, FIRST)
        model.freeze()
        before = model.counts.copy()
        with self.assertRaises(ValueError):
            model.add(ROW, good, False)
        model.infer(ROW, ORIGIN, VISIBLE)
        self.assertEqual(model.counts, before)

    def test_known_loss_uses_its_own_table_and_full_reuses_control(self):
        model = Models()
        all_lost, odd = Table(link=True), Table(link=True)
        views = read(("Please edit birch", "Please edit maple", "Please edit cedar", ""))
        for row, label in zip(views, (False, True, True, False), strict=True):
            model.add(ROW, row, label)
            all_lost.add(ROW, *row[1], label)
            odd.add(ROW, *row[2], label)
        model.freeze()
        all_lost.freeze()
        odd.freeze()
        controls = ((9, 10, None), (1, 100, False), (99, 100, True))
        result = model.infer(ROW, views[2][:3], controls)
        self.assertEqual(result[:3], controls)
        self.assertEqual(result[3], controls[0])
        self.assertEqual(result[4], all_lost.infer(ROW, *views[2][1]))
        self.assertEqual(result[5], odd.infer(ROW, *views[2][2]))
        self.assertEqual(result[9:], (controls[0], (1, 100, None), (99, 100, None)))


if __name__ == "__main__":
    unittest.main()
