"""Neutral, serial examples for the two-source closed-response check."""
import unittest

from phase_request_checked_history import CheckedHistory, fallback
from phase_request_completion_set import CompletionModel
from phase_request_handler_history import (CATALOG, COUNT, DESCRIBE, FORWARD,
                                           OPEN, READ_REMOTE, UNKNOWN)
from phase_request_outcome_history import Note
from phase_request_two_lines import ALL, DEPTH, GAP, SCALE
from phase_request_worker_history import Call, Result, Seen


RULES = {("GET", 40): (True, CATALOG), ("GET", 46): (False, READ_REMOTE),
         ("GET", 52): (True, UNKNOWN), ("POST", 40): (False, OPEN)}
BEFORE = Call("one", "alpha", "GET", 2, UNKNOWN)
NEXT = Call("two", "alpha", "GET", 2, DESCRIBE)
OK = Note("one", "alpha", "alpha", 10, 11, True)
NO = OK._replace(ok=False)
RECEIPT = (Seen("one", "alpha", 10),)
SOURCES = ("neither", "client", "format", "agreement")


def leaf(phase):
    return [-1, *(SCALE if i == phase else 0 for i in range(6))]


def model():
    # Distinguish no outcome, a failure, a success in a catalogue, and
    # a success in another or unknown handler. Ignore the current request.
    nodes = [[4, 1, 1, 2], leaf(0), [4, 3, 3, 4], [33+COUNT+CATALOG, 1, 5, 6],
             leaf(1), leaf(2), leaf(3)]
    return CompletionModel(dict(phase=nodes, owner=[[-1, SCALE, 0]],
                                threshold=50, cuts=[50]*6, lookup=[ALL]*COUNT))


def started(*, source="agreement", use_kind=True, size=40, call=BEFORE,
            status=None, joined=False, after="alpha", witness=None):
    obs = CheckedHistory(model(), RULES, source=source, use_kind=use_kind)
    obs.begin(10, call)
    obs.close(Result(call.token, after, status, joined), witness, size=size)
    if obs.broken:
        raise AssertionError("invalid test stream")
    return obs


class Checked(unittest.TestCase):
    def test_source_controls_for_same_closed_operation(self):
        # Expected values are (outcome, handler, resulting mask), one per source.
        empty = (0, UNKNOWN, 1)
        client = (1, UNKNOWN, 4)
        matched = (1, CATALOG, 8)
        failed = (2, READ_REMOTE, 2)
        for size, notes, expected in (
                (40, (OK,), (empty, client, matched, matched)),
                (40, (), (empty, empty, matched, empty)),
                (40, (NO,), (empty, (2, UNKNOWN, 2), matched, empty)),
                (46, (NO,), (empty, (2, UNKNOWN, 2), failed, failed)),
                (46, (OK,), (empty, client, failed, empty)),
                (52, (OK,), (empty, client, client, client)),
                (999, (OK,), (empty, client, empty, empty))):
            for mode, (mark, kind, mask) in zip(SOURCES, expected, strict=True):
                with self.subTest(mode=mode, size=size, notes=notes):
                    obs = started(source=mode, size=size)
                    estimate = obs.begin(20, NEXT, RECEIPT, notes=notes)
                    self.assertFalse(obs.broken)
                    self.assertEqual(obs.tracker.past[0], ((0, mark, 2*COUNT+kind),))
                    self.assertEqual(estimate.current, mask)

    def test_disabled_kind_and_previously_observed_kind(self):
        for source in ("format", "agreement"):
            obs = started(source=source, use_kind=False)
            self.assertEqual(obs.begin(20, NEXT, RECEIPT, notes=(OK,)).current, 4)
            self.assertEqual(obs.tracker.past[0], ((0, 1, 2*COUNT),))
            obs = started(source=source, call=BEFORE._replace(kind=DESCRIBE))
            obs.begin(20, NEXT, RECEIPT, notes=(OK,))
            self.assertEqual(obs.tracker.past[0], ((0, 1, 2*COUNT+DESCRIBE),))

    def test_primary_status_and_kind_take_precedence(self):
        for source in SOURCES:
            for status, size, note, mark in ((200, 46, NO, 1), (404, 40, OK, 2)):
                obs = started(source=source, call=BEFORE._replace(kind=DESCRIBE),
                              status=status, size=size)
                obs.begin(20, NEXT, RECEIPT, notes=(note,))
                self.assertEqual(obs.tracker.past[0], ((0, mark, 2*COUNT+DESCRIBE),))
            # The method does not infer a class alone for an already known mark.
            obs = started(source=source, status=200)
            obs.begin(20, NEXT, RECEIPT, notes=(OK,))
            self.assertEqual(obs.tracker.past[0], ((0, 1, 2*COUNT),))

    def test_independent_opening_and_relay_cannot_be_overwritten(self):
        for mode in SOURCES:
            post = BEFORE._replace(method="POST")
            obs = started(source=mode, call=post, after="beta", witness=True)
            obs.begin(20, NEXT._replace(before="beta"), notes=(NO._replace(after="beta"),))
            self.assertEqual(obs.tracker.past[0], ((1, 1, 2*COUNT+OPEN),))
            for call, size, kind in ((post, 40, FORWARD), (BEFORE, 46, READ_REMOTE)):
                obs = started(source=mode, call=call, size=size, joined=True)
                obs.begin(20, NEXT, RECEIPT, notes=(NO,))
                self.assertEqual(obs.tracker.past[0][-1][1:], (1, 2*COUNT+kind))

    def test_unavailable_or_invalid_observations_do_not_imply_agreement(self):
        for size in (None, -1, 40.0, False, "40"):
            obs = started(size=size)
            self.assertEqual(obs.begin(20, NEXT, RECEIPT, notes=(OK,)).current, 1)
        for notes in ((OK, NO), (NO, OK), (OK._replace(token="other"),),
                      (OK._replace(before="beta"),), (OK._replace(after="beta"),),
                      (OK._replace(received=20),), (OK._replace(returned=9),)):
            obs = started()
            self.assertEqual(obs.begin(20, NEXT, RECEIPT, notes=notes).current, 1)
            self.assertEqual(obs.tracker.past[0], ((0, 0, 2*COUNT),))

    def test_no_update_within_tick_or_retroactive_revision(self):
        obs = started(source="format")
        self.assertEqual(obs.tracker.past[0], ())
        original = obs.begin(10, NEXT)
        self.assertEqual(original.current, ALL)
        obs.close(Result("two", "alpha", None, False), size=46)
        answer = obs.begin(11, NEXT._replace(token="third"), RECEIPT)
        self.assertEqual(answer.current, 2)
        self.assertEqual(obs.tracker.past[0],
                         ((0, 1, 2*COUNT+CATALOG), (0, 2, 2*COUNT+DESCRIBE)))
        self.assertEqual(original.current, ALL)

    def test_later_confirmation_and_conflict_retract_only_inferred_fields(self):
        obs = started()
        original = obs.begin(20, NEXT, RECEIPT)
        obs.close(Result("two", "alpha", 200, False))
        obs.begin(30, NEXT._replace(token="three"), notes=(OK._replace(received=25),))
        self.assertEqual(obs.tracker.past[0][0], (0, 1, 2*COUNT+CATALOG))
        obs.close(Result("three", "alpha", 404, False))
        obs.begin(40, NEXT._replace(token="four"), notes=(NO._replace(received=35),))
        self.assertEqual(obs.tracker.past[0], ((0, 0, 2*COUNT), (0, 1, 2*COUNT+DESCRIBE),
                                               (0, 2, 2*COUNT+DESCRIBE)))
        self.assertEqual(original.current, 1)

    def test_same_size_distinct_methods_and_two_lines(self):
        obs = started()
        obs.begin(10, Call("other", "beta", "POST", 3, UNKNOWN))
        obs.close(Result("other", "beta", None, False), size=40)
        beta = Note("other", "beta", "beta", 10, 12, False)
        obs.begin(20, NEXT, RECEIPT, notes=(beta, OK, OK))
        self.assertEqual(obs.tracker.past, [((0, 1, 2*COUNT+CATALOG),),
                                            ((1, 2, 3*COUNT+OPEN),)])
        self.assertIsNone(obs.tracker.transfer[1])

    def test_expiry_and_rolling_window(self):
        obs = started(source="format")
        for j in range(DEPTH + 1):
            token = f"more{j}"
            obs.begin(20+j, BEFORE._replace(token=token))
            obs.close(Result(token, "alpha", None, False), size=40 if j % 2 else 46)
        obs.begin(30 + DEPTH, BEFORE._replace(token="tail"))
        expected = tuple((0, 1, 2*COUNT+CATALOG) if j % 2 else (0, 2, 2*COUNT+READ_REMOTE)
                         for j in range(1, DEPTH+1))
        self.assertEqual(obs.tracker.past[0], expected)
        obs.close(Result("tail", "alpha", None, False), size=40)
        obs.begin(31 + DEPTH + GAP, BEFORE._replace(token="fresh"))
        obs.close(Result("fresh", "alpha", None, False))
        obs.begin(32 + DEPTH + GAP, NEXT, notes=(OK,))
        self.assertEqual(obs.tracker.past[0], ((0, 0, 2*COUNT),))

    def test_modes_rules_and_call_site_copy(self):
        for bad in (dict(source="other"), dict(use_kind=1)):
            with self.assertRaises(ValueError):
                CheckedHistory(model(), RULES, **bad)
        for rules in ({("GET", -1):(True, UNKNOWN)}, {("GET", True):(True, CATALOG)},
                      {("GET", 1):(1, CATALOG)}, {("GET", 1):(True, COUNT)},
                      {("other", 1):(True, UNKNOWN)}):
            with self.assertRaises(ValueError):
                CheckedHistory(model(), rules)
        mapping = RULES.copy()
        obs = CheckedHistory(model(), mapping)
        mapping.clear()
        obs.begin(10, BEFORE)
        obs.close(Result("one", "alpha", None, False), size=40)
        self.assertEqual(obs.begin(20, NEXT, RECEIPT, notes=(OK,)).current, 8)

    def test_handler_must_match_method(self):
        for verb, kind in (("GET", OPEN), ("GET", FORWARD), ("POST", CATALOG),
                           ("POST", READ_REMOTE), ("POST", DESCRIBE)):
            with self.subTest(method=verb, kind=kind), self.assertRaises(ValueError):
                CheckedHistory(model(), {(verb, 1): (True, kind)})


class Fallback(unittest.TestCase):
    def test_every_pair_of_nonempty_masks(self):
        phases = {m:frozenset(i for i in range(6) if (1 << i) & m) for m in range(1, 64)}
        for old, prior in phases.items():
            for new, current in phases.items():
                expanded = len(prior) == 1 and prior < current
                self.assertEqual(fallback(new, old, UNKNOWN), old)
                self.assertEqual(fallback(new, old, UNKNOWN, only_expanded=True),
                                 old if expanded else new)
                for flag in (True, False):
                    self.assertEqual(fallback(new, old, DESCRIBE, only_expanded=flag), new)


if __name__ == "__main__":
    unittest.main()
