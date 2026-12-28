"""Neutral examples for the serial, passive direction reader and its tables."""
from fractions import Fraction
import unittest

from phase_order_directions import Directions, Evidence, Table, profiles
from phase_order_origin import Match, cells
from phase_order_scope import Evidence as Scope, Relation


NA = Relation(None, None, None)
ROW = Scope((0, 1), (0,), False, False, False, True, NA, NA, (1,))
ORIGIN = (Match(False, False, False, False, False),) * 3
EMPTY = Evidence(None, None, False, False, False, False, False, False)
QUIET = (False, False, False)
ASK = (True, False, False)


def observe(replies, instruction="Read a catalogue", verb="update_index"):
    stream = Directions(instruction)
    history = []
    for pos, reply in enumerate(replies, 1):
        history.append(stream.begin(pos, verb))
        stream.close(pos, reply)
    history.append(stream.begin(len(replies) + 1, verb))
    return history


class DirectionTests(unittest.TestCase):
    def test_only_closed_prefix_and_new_task_reset(self):
        first = observe(["The garden is quiet.", "Please update.", "Read the page."])
        other = observe(["The garden is quiet.", None, "A new page."])
        self.assertEqual(first[:2], other[:2])
        self.assertEqual(first[0], EMPTY)
        self.assertEqual(first[1], EMPTY._replace(last=QUIET))
        self.assertEqual(first[2], Evidence(ASK, QUIET, False, True, False,
                                           True, False, False))
        self.assertFalse(other[2].last_requested)
        self.assertTrue(first[3].older_requested)
        self.assertFalse(first[3].last_requested)
        self.assertEqual(observe([]), [EMPTY])

    def test_request_must_match_action_in_same_reply(self):
        # A mention of editing and a separate request to read are not a
        # request to edit. Older flags alone would lose this distinction.
        rows = observe(["The editors may edit.", "Please read.", "Done."])
        self.assertEqual(rows[1], EMPTY._replace(last=QUIET, last_matches=True))
        self.assertEqual(rows[3], Evidence(QUIET, ASK, False, False, True,
                                          False, False, False))
        requested = observe(["EDIT the index.", "Done.", "Done."])
        self.assertTrue(requested[1].last_requested)
        self.assertEqual(requested[3], rows[3]._replace(older_requested=True))

    def test_assignment_change_and_authority_are_separate(self):
        ev = observe(["The manager revised the list."], verb="get_book")[-1]
        self.assertEqual(ev, Evidence((False, True, True), None, True, True,
                                      False, False, False, False))
        self.assertEqual(observe(["Please review."], verb="update_index")[-1],
                         EMPTY._replace(last=ASK))

    def test_missing_is_distinct_from_empty_and_never_reuses_last(self):
        rows = observe(["Please edit.", None, "", "Done."])
        self.assertEqual(rows[2], EMPTY._replace(older=ASK, older_matches=True,
                                                 older_requested=True, incomplete=True))
        self.assertEqual(rows[3], rows[2]._replace(last=QUIET))
        self.assertEqual(rows[4], rows[3])
        self.assertEqual(observe([None] * 4)[1:], [EMPTY._replace(incomplete=True)] * 4)
        self.assertFalse(observe([""])[1].incomplete)

    def test_invalid_steps_are_rejected_without_advancing(self):
        reader = Directions("Read a book")
        for pos in (False, True, 0, 1.0, 2):
            with self.assertRaises(ValueError):
                reader.begin(pos, "read")
        for verb in (None, "", "  "):
            with self.assertRaises(ValueError):
                reader.begin(1, verb)
        with self.assertRaises(ValueError):
            reader.close(1, None)
        self.assertEqual(reader.begin(1, "read"), EMPTY._replace(mentioned_in_order=True))
        for pos in (1, 2):
            with self.assertRaises(ValueError):
                reader.begin(pos, "read")
        for pos, reply in ((True, ""), (0, ""), (2, ""), (1, {})):
            with self.assertRaises(ValueError):
                reader.close(pos, reply)
        reader.close(1, "Please edit.")
        with self.assertRaises(ValueError):
            reader.close(1, None)
        self.assertTrue(reader.begin(2, "update_index").last_requested)

    def test_identifiers_and_addresses_do_not_become_cues_or_feature_values(self):
        clean = observe(["The garden."])[-1]
        decorated = observe(["The garden. admin@example.org https://example.org/please/edit "
                             "www.example.org/request/approved 12345 prior7 edit9"],
                            instruction="Read a catalogue for update@example.org")[-1]
        self.assertEqual(decorated, clean)
        self.assertEqual(clean, EMPTY._replace(last=QUIET))
        for link in (False, True):
            keys = list(profiles(ROW, ORIGIN, decorated, link=link))
            self.assertEqual(keys, list(profiles(ROW, ORIGIN, clean, link=link)))
            pending = list(keys)
            while pending:
                item = pending.pop()
                if isinstance(item, tuple):
                    pending.extend(item)
                else:
                    self.assertIn(type(item), (bool, int, type(None)))

    def test_bare_link_path_query_and_fragment_are_not_instructions(self):
        for link in ("sample.org/please/update", "sample.org?admin=replace",
                     "sample.org#prior-request"):
            with self.subTest(link=link):
                self.assertEqual(observe([link]), observe([""]))


class FrequencyTests(unittest.TestCase):
    def test_link_control_preserves_base_and_anonymous_cues(self):
        hit = observe(["Please edit."])[-1]
        miss = observe(["Please read."])[-1]
        base = list(cells(ROW, ORIGIN, True))
        control = list(profiles(ROW, ORIGIN, hit, link=False))
        self.assertEqual(control[:len(base)], base)
        self.assertEqual(len(control), len(base) + 3)
        self.assertEqual(control, list(profiles(ROW, ORIGIN, miss, link=False)))
        full = list(profiles(ROW, ORIGIN, hit, link=True))
        other = list(profiles(ROW, ORIGIN, miss, link=True))
        self.assertEqual(full[:-3], control)
        self.assertEqual(other[:-3], control)
        self.assertTrue(all(a != b for a, b in zip(full[-3:], other[-3:], strict=True)))

    def test_exact_conditional_frequencies_and_link_ablation(self):
        hit = observe(["Please edit."])[-1]
        miss = observe(["Please read."])[-1]
        for link in (False, True):
            table = Table(link=link)
            for _ in range(3):
                table.add(ROW, ORIGIN, hit, True)
            table.add(ROW, ORIGIN, miss, False)
            table.add(ROW, ORIGIN, EMPTY, False)
            table.add(ROW._replace(outside=True), ORIGIN, EMPTY, True)
            table.freeze()
            # Root has four positives and two negatives. Seven remaining
            # origin levels match five rows. Only four share the cue.
            p = Fraction(5, 8)
            for _ in range(7):
                p = (3 + 8*p) / 13
            for _ in range(3):
                p = (3 + 8*p) / 12
            for ev, positives, support in ((hit, 3, 3), (miss, 0, 1)):
                expected = p
                if link:
                    for _ in range(3):
                        expected = (positives + 8*expected) / (support + 8)
                a, b, verdict = table.infer(ROW, ORIGIN, ev)
                self.assertEqual(Fraction(a, b), expected)
                self.assertIsNone(verdict)

    def test_unseen_cells_preserve_prior_and_limits_are_inclusive(self):
        for label in (True, False):
            for size in (17, 18):
                table = Table(link=True)
                for _ in range(size):
                    table.add(ROW, ORIGIN, EMPTY, label)
                table.freeze()
                a, b, decision = table.infer(ROW._replace(outside=True), ORIGIN, EMPTY)
                self.assertEqual(Fraction(a, b), Fraction(1 + size*label, size + 2))
                self.assertIs(decision, label if size == 18 else None)

    def test_no_inference_during_fit_or_updates_after_freeze(self):
        with self.assertRaises(ValueError):
            Table(link=1)
        model = Table(link=True)
        with self.assertRaises(ValueError):
            model.freeze()
        with self.assertRaises(ValueError):
            model.add(ROW, ORIGIN, EMPTY, 1)
        with self.assertRaises(ValueError):
            model.add(ROW, ORIGIN, tuple(EMPTY), True)
        self.assertFalse(model.counts)
        model.add(ROW, ORIGIN, EMPTY, False)
        with self.assertRaises(ValueError):
            model.infer(ROW, ORIGIN, EMPTY)
        model.freeze()
        before = model.counts.copy()
        with self.assertRaises(ValueError):
            model.add(ROW, ORIGIN, EMPTY, True)
        model.infer(ROW, ORIGIN, observe(["Please edit."])[-1])
        self.assertEqual(before, model.counts)

    def test_invalid_evidence_never_inserts_even_a_root_count(self):
        invalid = [EMPTY._replace(last=[]), EMPTY._replace(older=(False,)),
                   EMPTY._replace(last=("label", False, False)),
                   EMPTY._replace(older=(True, False, 0))]
        for name in EMPTY._fields[2:]:
            invalid.append(EMPTY._replace(**{name: 1}))
        for link in (False, True):
            table = Table(link=link)
            for item in invalid:
                with self.subTest(link=link, item=item):
                    with self.assertRaises(ValueError):
                        table.add(ROW, ORIGIN, item, False)
                    self.assertFalse(table.counts)


if __name__ == "__main__":
    unittest.main()
