"""Tests for joint/binding37_check.py (message 07 of Codex, series binding37/direct).

Run from analyses/claude_validation/article3:

    python -B -m unittest tests.test_joint_binding37 -v

The pure rules are tested first.  The class Archive reruns the whole program and compares
the result with joint/binding37_check.json; it is skipped with a message when the series
is not found (set CV_MAIN_ROOT to a checkout of main, or bring the branch up to main).
A skip is not a pass.
"""
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import binding37_check as B  # noqa: E402

SERIES = B.series_dir()


class Rules(unittest.TestCase):
    def test_four_source_code(self):
        answers = {name: ["q0"] for name in B.FOUR_SOURCES}
        self.assertEqual(B.four_source_code(answers, 3), "0000")
        answers["direct"] = ["q3"]
        answers["header"] = ["q0", "q3"]
        self.assertEqual(B.four_source_code(answers, 3), "00?1")
        self.assertIsNone(B.four_source_code({name: list(B.P.PHASES) for name in B.FOUR_SOURCES}, 3))

    def test_pairs_are_the_ones_of_the_message(self):
        self.assertEqual(B.PAIRS, ((3, 509, 260), (5, 747, 467)))
        self.assertEqual(B.FOUR_SOURCES, ("dispatch", "descriptor", "header", "direct"))


@unittest.skipIf(SERIES is None, "series binding37/direct not found: set CV_MAIN_ROOT or update the branch")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads(B.base.dump(B.compute()))
        cls.stored = json.loads(B.OUTPUT.read_text(encoding="utf-8"))

    def test_equal_to_stored_json(self):
        self.assertEqual(self.result, self.stored)

    def test_every_check_holds(self):
        self.assertTrue(self.result["all_checks_hold"], self.result["checks"])
        for node in B.NODES:
            self.assertEqual(self.result["agreement_with_codex_rows"][node], dict(operations=5600, equal=5600))
            self.assertEqual(self.result["rule_d_vs_codex_pick"][node]["different"], 0)
            for counts in self.result["tallies"][node].values():
                self.assertEqual(sum(counts), 5600)

    def test_error_is_present_at_issue_and_no_second_record_exists(self):
        for node, excluded, unanimous in (("observed", 1200, (200, 200)), ("observed_mtd", 1194, (199, 199))):
            rec = self.result["recognition"][node]
            self.assertEqual(rec["write_before_observation_cut"], 5600)
            self.assertEqual(rec["second_record_of_role"], 0)
            self.assertEqual(rec["variants"]["direct"]["excluded"], excluded)
            four = rec["four_sources"]
            self.assertEqual((four["all_say_regular_reference_other"], four["all_say_other_reference_regular"]),
                             unanimous)
            self.assertEqual(set(four["all_say_regular_reference_other_by_condition"]), {"shared_grant"})

    def test_pairs_of_message_07(self):
        self.assertTrue(all(c["reproduced"] for c in self.result["message_07"]))
        for pair, role, by_reference in zip(self.result["pairs"], ("q3", "q5"), ("aS", "aE")):
            regular, other = pair["sessions"]
            self.assertTrue(pair["answers_equal_in_both_sessions"] and pair["both_timely"])
            self.assertEqual(pair["correct_answers"], [1, 2])
            self.assertEqual((regular["reference"], other["reference"]), ("q0", role))
            self.assertTrue(regular["observer_assignment_equals_primary"])
            self.assertFalse(other["observer_assignment_equals_primary"])
            for side in (regular, other):
                p = side["proposals"]
                self.assertEqual(set(p["issued_answer"]["PI_phase|both"].values()), {"a0"})
                self.assertEqual(p["two_roles"]["PI_phase|both"],
                                 dict(codex_pick="a0", rule_d="a0", variant_b=by_reference))
                self.assertEqual(set(p["two_roles"]["PI_phase|none"].values()), {"a0"})
                self.assertFalse(p["reference"]["available_to_controller"])
            self.assertEqual(set(regular["proposal_kept_under_reference"]["PI_phase|both"].values()), {True})
            self.assertEqual(set(other["proposal_kept_under_reference"]["PI_phase|both"].values()), {False})
            self.assertEqual(set(other["proposals"]["reference"]["PI_phase|both"].values()), {by_reference})
            self.assertEqual(set(other["proposal_kept_under_reference"]["PI_phase|none"].values()), {True})


if __name__ == "__main__":
    unittest.main()
