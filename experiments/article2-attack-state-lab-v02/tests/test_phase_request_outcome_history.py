"""Synthetic, anonymous observation streams. No clocks, clients or archive I/O."""
from itertools import product
import unittest

from phase_request_completion_set import CompletionModel
from phase_request_handler_history import CATALOG, COUNT, FORWARD, OPEN, READ_REMOTE, UNKNOWN
from phase_request_outcome_history import EvidenceArrival, MarkModel, Note
from phase_request_two_lines import ALL, DEPTH, GAP, METHOD, SCALE
from phase_request_worker_history import Call, Result, Seen


def leaf(phase):
    return [-1, *(SCALE if i == phase else 0 for i in range(6))]


def spec(*nodes):
    return dict(phase=list(nodes), owner=[[-1, SCALE, 0]], threshold=50,
                cuts=[50]*6, lookup=[ALL]*COUNT)


def by_last_mark():
    # Unknown, successful and other codes yield distinct singleton masks.
    return spec([4, 1, 1, 2], leaf(0), [4, 3, 3, 4], leaf(1), leaf(2))


def reader(*, forward=False):
    return EvidenceArrival(CompletionModel(by_last_mark()), forward=forward)


def step(observer, at, token, *, before="alpha", after=None, method="GET",
         kind=UNKNOWN, status=None, joined=False, witness=None, notes=()):
    answer = observer.begin(at, Call(token, before, method, 2, kind), notes=notes)
    observer.close(Result(token, before if after is None else after, status, joined), witness)
    if observer.broken:
        raise AssertionError("unexpected loss of the test stream")
    return answer


BASE = Note("old", "alpha", "alpha", 10, 11, True)
NOW = Call("new", "alpha", "GET", 2, CATALOG)
RECEIPT = (Seen("old", "alpha", 10),)


class PriorOutcomeTests(unittest.TestCase):
    def test_strict_delivery_and_inclusive_return_boundaries(self):
        for ok, mark, mask in ((True, 1, 2), (False, 2, 4)):
            for returned, received in ((10, 10), (10, 19), (19, 19)):
                with self.subTest(ok=ok, returned=returned, received=received):
                    obs = reader()
                    step(obs, 10, "old")
                    note = BASE._replace(ok=ok, returned=returned, received=received)
                    result = obs.begin(20, NOW, RECEIPT, notes=(note,))
                    self.assertFalse(obs.broken)
                    self.assertEqual(obs.tracker.past[0], ((0, mark, 2*COUNT),))
                    self.assertEqual(result.current, mask)

    def test_each_binding_and_time_field_must_match(self):
        for bad in (BASE._replace(token="unrelated"), BASE._replace(before="beta"),
                    BASE._replace(after="beta"), BASE._replace(returned=9),
                    BASE._replace(received=9), BASE._replace(received=20),
                    BASE._replace(received=21), BASE._replace(ok=1),
                    BASE._replace(received=11.0)):
            with self.subTest(note=bad):
                obs = reader()
                step(obs, 10, "old", kind=CATALOG)
                result = obs.begin(20, NOW, RECEIPT, notes=(bad,))
                if obs.broken:
                    self.assertEqual(result, (ALL,)*3)
                else:
                    self.assertEqual(obs.tracker.past[0], ((0, 0, 2*COUNT+CATALOG),))
                    self.assertIn(result.current, (1, ALL))

    def test_duplicate_and_conflict_in_one_group_are_order_independent(self):
        negative = BASE._replace(ok=False)
        for notes, mark in (((BASE, BASE), 1), ((negative, negative), 2),
                            ((BASE, negative), 0), ((negative, BASE, negative), 0)):
            with self.subTest(notes=notes):
                obs = reader()
                step(obs, 10, "old", kind=CATALOG)
                obs.begin(20, NOW, RECEIPT, notes=notes)
                self.assertFalse(obs.broken)
                self.assertEqual(obs.tracker.past[0], ((0, mark, 2*COUNT+CATALOG),))
                self.assertEqual(obs.conflicts, int(mark == 0))
                self.assertEqual(obs.restored, int(mark != 0))

    def test_later_contradiction_changes_history_only(self):
        obs = reader()
        step(obs, 10, "old")
        previous = obs.begin(20, NOW, RECEIPT, notes=(BASE,))
        self.assertEqual(previous.current, 2)
        issued = tuple(previous)
        obs.close(Result("new", "alpha", 200, False))
        dissent = BASE._replace(received=21, ok=False)
        step(obs, 30, "third", notes=(dissent,))
        self.assertEqual([x[1] for x in obs.tracker.past[0]], [0, 1])
        step(obs, 40, "fourth", notes=(BASE, dissent))
        self.assertEqual(obs.tracker.past[0][0][1], 0)
        self.assertEqual((obs.restored, obs.conflicts), (1, 1))
        self.assertEqual(tuple(previous), issued)

    def test_measured_status_is_never_overwritten(self):
        for status, expected in ((200, 1), (299, 1), (300, 2), (404, 2)):
            obs = reader()
            step(obs, 10, "old", status=status)
            obs.begin(20, NOW, RECEIPT, notes=(BASE._replace(ok=expected == 2),))
            self.assertEqual(obs.tracker.past[0][-1][1], expected)

    def test_no_premature_application_in_an_open_group(self):
        obs = reader()
        step(obs, 10, "old")
        original = obs.begin(20, NOW, RECEIPT)
        self.assertEqual(original.current, 1)
        obs.close(Result("new", "alpha", 200, False))
        result = obs.begin(20, NOW._replace(token="concurrent"), notes=(BASE,))
        if obs.broken:
            self.assertEqual(result, (ALL,)*3)
        else:
            self.assertEqual(obs.tracker.past[0][0][1], 0)
        self.assertEqual(original.current, 1)

    def test_equal_times_and_two_lines_stay_distinct(self):
        obs = reader()
        step(obs, 10, "old")
        step(obs, 10, "middle", before="beta")
        step(obs, 10, "last")
        obs.begin(20, NOW, notes=(Note("middle", "beta", "beta", 10, 11, False),
                                 Note("last", "alpha", "alpha", 10, 11, True)))
        self.assertFalse(obs.broken)
        self.assertEqual([x[1] for x in obs.tracker.past[0]], [0, 1])
        self.assertEqual([x[1] for x in obs.tracker.past[1]], [2])

    def test_receipt_must_name_both_sides_of_a_rotation(self):
        for before, after, expected in (("alpha", "beta", 1), ("beta", "beta", 0),
                                        ("alpha", "alpha", 0)):
            obs = reader()
            step(obs, 10, "old", method="POST", after="beta")
            note = Note("old", before, after, 10, 11, True)
            result = obs.begin(20, NOW._replace(before="beta"), notes=(note,))
            if obs.broken:
                self.assertEqual(expected, 0)
                self.assertEqual(result, (ALL,)*3)
            else:
                self.assertEqual(obs.tracker.past[0], ((1, expected, 2*COUNT),))

    def test_evicted_tokens_do_not_alias_newer_steps(self):
        obs = reader()
        for i in range(DEPTH + 4):
            step(obs, 10 + i, f"r{i}")
        old = Note("r3", "alpha", "alpha", 13, 14, True)
        retained = Note("r4", "alpha", "alpha", 14, 15, False)
        obs.begin(100 + DEPTH, NOW, notes=(old, retained))
        self.assertFalse(obs.broken)
        self.assertEqual([x[1] for x in obs.tracker.past[0]], [2] + [0]*(DEPTH-1))

    def test_late_note_does_not_restart_expired_history(self):
        obs = reader()
        step(obs, 10, "old")
        step(obs, 11 + GAP, "fresh")
        obs.begin(12 + GAP, NOW, notes=(BASE._replace(received=11 + GAP),))
        self.assertEqual(obs.tracker.past[0], ((0, 0, 2*COUNT),))

    def test_exact_age_limit_and_no_binding_from_status_alone(self):
        obs = reader()
        step(obs, 10, "old")
        ans = obs.begin(10 + GAP, NOW, notes=(BASE,))
        self.assertEqual(obs.tracker.past[0][0][1], 1)
        self.assertEqual(ans, (ALL,)*3)
        self.assertFalse(obs.broken)

    def test_no_future_note_buffer(self):
        obs = reader()
        step(obs, 10, "old")
        step(obs, 20, "later", notes=(BASE._replace(received=30),))
        obs.begin(31, NOW)
        self.assertEqual([x[1] for x in obs.tracker.past[0]], [0, 0])


class ForwardTests(unittest.TestCase):
    def test_positive_transfer_recovers_by_method_after_commit(self):
        for method, kind in (("GET", READ_REMOTE), ("POST", FORWARD)):
            for enabled in (False, True):
                obs = reader(forward=enabled)
                step(obs, 10, "old", method=method, joined=True)
                self.assertEqual(obs.tracker.past[0], ())
                obs.begin(20, NOW)
                self.assertFalse(obs.broken)
                self.assertEqual(obs.tracker.past[0],
                                 ((METHOD[method], int(enabled), 2*COUNT+(kind if enabled else 0)),))

    def test_silence_known_conflict_and_rotation_are_not_positive_transfers(self):
        for fields, expected in (({}, (0, UNKNOWN)), (dict(joined=True, status=404), (2, UNKNOWN)),
                                 (dict(joined=True, kind=CATALOG), (0, CATALOG)),
                                 (dict(joined=True, after="beta"), (0, UNKNOWN))):
            with self.subTest(fields=fields):
                obs = reader(forward=True)
                step(obs, 10, "old", **fields)
                obs.begin(20, NOW._replace(before=fields.get("after", "alpha")))
                mark, kind = expected
                self.assertEqual(obs.tracker.past[0], ((0, mark, 2*COUNT+kind),))

    def test_confirmed_opening_preserves_its_class(self):
        obs = reader(forward=True)
        step(obs, 10, "old", method="POST", after="beta", witness=True)
        obs.begin(20, NOW._replace(before="beta"))
        self.assertEqual(obs.tracker.past[0], ((1, 1, 2*COUNT + OPEN),))

    def test_long_tied_group_retains_mapping_and_disables_single_transfer(self):
        obs = reader(forward=True)
        for i in range(DEPTH + 3):
            step(obs, 10, f"r{i}", method="POST", joined=bool(i % 2))
        obs.begin(20, NOW, notes=(Note("r4", "alpha", "alpha", 11, 12, False),))
        self.assertFalse(obs.broken)
        expected = tuple((1, 1, 2*COUNT+FORWARD) if i % 2 else
                         (1, 2 if i == 4 else 0, 2*COUNT)
                         for i in range(3, DEPTH + 3))
        self.assertEqual(obs.tracker.past[0], expected)
        self.assertIsNone(obs.tracker.transfer[0])


class MarkTests(unittest.TestCase):
    def test_no_visible_kind_in_last_four(self):
        partial = MarkModel(by_last_mark())
        for h in ((), ((0,1,CATALOG),)+((0,0,0),)*4):
            self.assertEqual(partial.resolve(h,"GET",2,UNKNOWN),{(UNKNOWN,(ALL,ALL))})

    def test_only_status_is_completed_against_dense_enumeration(self):
        # A current unknown class and a previous unknown class exercise
        # distinct projections. Expanding either to known would add q5.
        config = spec([33, 1, 6, 1], [33+COUNT, 1, 6, 2], [4, 3, 3, 4],
                      [7, 3, 5, 7], leaf(2), leaf(0), leaf(5), leaf(1))
        partial = MarkModel(config)
        dense = CompletionModel(config)
        for marks in product((0, 1, 2), repeat=2):
            history = ((1, marks[0], 2*COUNT+OPEN), (0, marks[1], 2*COUNT))
            possibilities = [(m,) if m else (1, 2) for m in marks]
            expected = set()
            for first, last in product(*possibilities):
                complete = ((1, first, 2*COUNT+OPEN), (0, last, 2*COUNT))
                expected.add((UNKNOWN, dense.infer(complete, "GET", 2, UNKNOWN)))
            with self.subTest(marks=marks):
                self.assertEqual(set(partial.resolve(history, "GET", 2, UNKNOWN)), expected)

    def test_joint_success_counts_and_previous_post_on_fixed_unknown_kind(self):
        # A previous POST contributes to both windows and to its own lag.
        config = spec([15, 3, 1, 2], [26, 3, 3, 4], [31, 5, 5, 6],
                      leaf(0), leaf(1), leaf(2), leaf(3))
        partial = MarkModel(config)
        dense = CompletionModel(config)
        for bits in product((0, 1, 2), repeat=5):
            def rows(marks):
                return tuple((int(i == 2), value, 2*COUNT + (CATALOG if i == 4 else 0))
                             for i, value in enumerate(marks))

            choices = [(m,) if m else (1, 2) for m in bits]
            expected = {(CATALOG, dense.infer(rows(c), "GET", 2, CATALOG))
                        for c in product(*choices)}
            with self.subTest(marks=bits):
                self.assertEqual(set(partial.resolve(rows(bits), "GET", 2, CATALOG)), expected)


if __name__ == "__main__":
    unittest.main()
