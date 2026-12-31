"""Artificial messages, no downloads."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import iam388 as s


def event(t, k, os="", act="log_in", u="user"):
    return t, u, k, act, False, (os, "", ""), "portal"


class Attribution(unittest.TestCase):
    def test_latest_of_multiple_matching(self):
        rows = [event(1, "z", "a"), event(2, "x", "a"), event(3, "y", "b"),
                event(4, "hidden", "a", "read"), event(5, "hidden", "", "read")]
        pred = list(s.forecast(rows))
        self.assertEqual(pred[-2][0], ("y", None, "x", "x", 3))
        self.assertEqual(pred[-1][0], ("y", "y", "y", "y", 3))

    def test_tied_conflict_and_warning(self):
        rows = [event(1, "x", "a"), event(1, "y", "a"), event(2, "any", "a", "read"),
                event(3, "z", "b"), event(4, "x", "a", "flag_session_mismatch"),
                event(5, "z", "b", "log_out"), event(6, "x", "a", "read")]
        pred = list(s.forecast(rows))
        self.assertEqual(pred[2][0], (None, None, None, None, 2))
        self.assertEqual(pred[4][0], ("z", "z", "z", None, 3))
        self.assertIsNone(pred[6][0].fit)
        self.assertEqual(pred[6][1].candidates, 3)

    def test_unknown_generation_is_not_a_winner(self):
        rows = [event(1, "x", "a"), event(2, "y", "b"),
                event(2, "y", "b", "log_out"), event(3, "secret", "a", "read")]
        self.assertEqual(list(s.forecast(rows))[-1][0], (None, None, None, None, 2))

    def test_current_key_and_peers_cannot_help(self):
        rows = [event(1, "x"), event(2, "y"), event(2, "x", act="read")]
        alone = [event(1, "x"), event(2, "different", act="read")]
        self.assertEqual(list(s.forecast(rows))[-1], list(s.forecast(alone))[-1])
        self.assertEqual(list(s.forecast(rows))[-1][0].fit, "x")

    def test_same_control_and_transition_matrix(self):
        rows = [event(1, "x", "a"), event(2, "y", "b"), event(3, "x", "a", "read"),
                event(4, "x", "a", "read"), event(5, "x", "b", "read", "v")]
        ref = list(s.prior.forecast(rows))
        guess = list(s.forecast(rows))
        for actual, control in zip(guess, ref, strict=True):
            for view, baseline in zip(actual, control, strict=True):
                self.assertEqual((view.fallback, view.candidates), (baseline[3], baseline[5]))
        out = s.score(rows, guess, s.prior.measure(rows, ref))
        self.assertEqual(out["multiple"]["full/fit"]["transitions"][3], 2)
        self.assertEqual(out["without_largest_actor"]["n"], 1)


if __name__ == "__main__":
    unittest.main()
