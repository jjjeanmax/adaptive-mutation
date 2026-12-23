"""Tests for joint/obligation36_check.py (message 06 of Codex, series obligation36/watch).

Run from analyses/claude_validation/article3:

    python -B -m unittest tests.test_joint_obligation36 -v

The pure rules are tested first.  The class Archive reruns the whole program (own reading
of the primary records, the audit and choice.pick of Codex in separate interpreters, his
compare.py unchanged) and compares the result with joint/obligation36_check.json.  It is
skipped with a message when the series is not found: set CV_MAIN_ROOT to a checkout of
main, or bring the branch up to main.  A skip is not a pass.
"""
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import obligation36_check as C  # noqa: E402

SERIES = C.series_dir()
SINGLE = {"q0": "a0", "q1": "aS", "q2": "aS", "q3": "aS", "q4": "a0", "q5": "aE"}


def toy_table():
    """A table of the same shape as the one returned by choice.pick: q0 in a set keeps a0."""
    actions = {(q,): a for q, a in SINGLE.items()}
    actions.update({("q0", q): "a0" for q in C.P.PHASES[1:]})
    actions[tuple(C.P.PHASES)] = "a0"
    return dict(histories=["both"], actions={("PI_phase", "both"): actions})


def row(first, second, answer, age=1):
    return dict(labels=[first, second], age=age, timely=age < C.AGE_NS,
                answers={v: list(answer) for v in C.VARIANTS})


class Rules(unittest.TestCase):
    def test_answer_status(self):
        self.assertEqual(C.answer_status(["q0"], "q0", True), "correct")
        self.assertEqual(C.answer_status(["q0"], "q5", True), "excluded")
        self.assertEqual(C.answer_status(["q0", "q5"], "q5", True), "ambiguous")
        self.assertEqual(C.answer_status(["q0"], "q0", False), "late")

    def test_two_roles_keep_under_d_and_act_under_b(self):
        table = toy_table()
        for rule, expected in (("codex_pick", "a0"), ("rule_d", "a0"), ("variant_b", "aE")):
            self.assertEqual(C.propose(rule, table, "PI_phase", "both", ["q0", "q5"]), expected)
        for rule in C.RULES:
            self.assertEqual(C.propose(rule, table, "PI_phase", "both", ["q0"]), "a0")
            self.assertEqual(C.propose(rule, table, "PI_phase", "both", ["q3"]), "aS")
            # q4 alone proposes a0 in this table, so even variant B keeps the configuration
            self.assertEqual(C.propose(rule, table, "PI_phase", "both", ["q0", "q4"]), "a0")

    def test_stale_answer_becomes_a_miss_or_an_extra_proposal(self):
        table = toy_table()
        rows = [row("q0", "q5", ["q0"]),            # right when issued, then stale: a miss
                row("q3", "q0", ["q3"]),            # right when issued, then stale: an extra proposal
                row("q0", "q0", ["q0", "q3"]),      # ambiguous, regular work
                row("q3", "q3", ["q0", "q3"]),      # ambiguous, another role: a miss at both records
                row("q5", "q5", ["q5"], age=C.AGE_NS)]   # late: masked, never counted as equal
        first = C.tally(rows, table, "rule_d", "PI_phase", "both", "both", 0)
        second = C.tally(rows, table, "rule_d", "PI_phase", "both", "both", 1)
        self.assertEqual(first, [3, 0, 1, 0, 1])
        self.assertEqual(second, [1, 1, 2, 0, 1])
        self.assertEqual(C.tally(rows, table, "variant_b", "PI_phase", "both", "both", 0), [3, 1, 0, 0, 1])
        self.assertEqual(sum(first), len(rows))

    def test_late_set_is_the_full_set(self):
        self.assertEqual(C.P.rule_d(list(C.P.PHASES), SINGLE), ("a0", C.P.REASON_LATE))


@unittest.skipIf(SERIES is None, "series obligation36/watch not found: set CV_MAIN_ROOT or update the branch")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads(C.dump(C.compute()))
        cls.stored = json.loads(C.OUTPUT.read_text(encoding="utf-8"))

    def test_equal_to_stored_json(self):
        self.assertEqual(self.result, self.stored)

    def test_every_check_holds(self):
        self.assertTrue(self.result["all_checks_hold"], self.result["checks"])
        for node in C.NODES:
            self.assertEqual(self.result["agreement_with_codex_rows"][node], dict(operations=2400, equal=2400))
        self.assertEqual(self.result["compare_py_rerun"]["lines_equal_to_own_tally"], 448)

    def test_numbers_of_message_06(self):
        cell = self.result["tallies"]["observed"]
        self.assertEqual(cell["codex_pick|PI_phase|both|both|0"], [2034, 0, 366, 0, 0])
        self.assertEqual(cell["codex_pick|PI_phase|both|both|1"], [1806, 114, 480, 0, 0])
        self.assertEqual(self.result["tallies"]["observed_mtd"]["codex_pick|PI_phase|both|both|1"],
                         [1759, 120, 473, 0, 48])
        self.assertTrue(all(c["reproduced"] for c in self.result["message_06"]))

    def test_rule_d_equals_codex_pick_and_every_case_is_counted(self):
        for node in C.NODES:
            for policy in C.PHASE_POLICIES:
                self.assertEqual(self.result["rule_d_vs_codex_pick"][node][policy]["different"], 0)
            for counts in self.result["tallies"][node].values():
                self.assertEqual(sum(counts), 2400)

    def test_staleness_is_separate_from_an_error_at_issue(self):
        for node, stale in (("observed", 300), ("observed_mtd", 288)):
            s = self.result["staleness"][node]
            self.assertEqual((s["role_changed"], s["operations"]), (400, 2400))
            self.assertEqual(s["role_changed_by_condition"], {"changed": 400})
            self.assertEqual(s["final_write_after_use"], 2400)
            main = s["variants"]["both"]
            self.assertEqual(main["correct_when_issued_then_stale"], stale)
            self.assertEqual(main["wrong_at_first_record"], 0)
            self.assertEqual(sum(main["first_record"].values()), 2400)

    def test_example_session_26(self):
        ex = self.result["example"]
        self.assertTrue(ex["same_session_and_packet"])
        for task, final, by_reference in zip(ex["tasks"], ("q5", "q3"), ("aE", "aS")):
            self.assertEqual(task["age_ns"], 10946711)
            self.assertEqual(task["answers_at_consumer"]["both"], ["q0"])
            self.assertEqual((task["reference_first_record"], task["reference_second_record"]), ("q0", final))
            self.assertGreater(task["second_write_after_use_ns"], 0)
            p = task["proposals"]
            self.assertEqual(set(p["issued_answer"]["PI_phase|both"].values()), {"a0"})
            self.assertEqual(p["two_roles"]["PI_phase|both"],
                             dict(codex_pick="a0", rule_d="a0", variant_b=by_reference))
            self.assertEqual(set(p["reference_second_record"]["PI_phase|both"].values()), {by_reference})
            self.assertEqual(set(p["reference_second_record"]["PI_phase|none"].values()), {"a0"})
            self.assertFalse(p["reference_second_record"]["available_to_controller_at_first_issue"])


if __name__ == "__main__":
    unittest.main()
