"""Agreement of the stored results of independent recounts of ledger48, disagreement48 and approval49.

Seven programs written by different reviewers recount the same archives with their own
readers (joined by identity.operation): disagreement48_check.py (D48), ledger48_check.py
(L48), phase_direct.py (PD48), common/series48.py (S48), approval49_check.py (A49) and the
blind crosscheck/series48_blind.py (X48, written before the documents of Codex were read).
This test needs no archive: it compares the stored JSON files with each other, so a change of
one program that is not repeated by the others is found.  Evidence kind of all compared
numbers: recount of old journals.  A disagreement is a failure, not a warning.
"""
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
CV = ARTICLE.parent
MODES = ("static", "phase", "observable", "ledger_phase", "ledger_direct")
PAIRS = (("phase", "observable"), ("ledger_phase", "ledger_direct"))


def load(relative):
    return json.loads((CV / relative).read_text(encoding="utf-8"))


D48 = load("article3/joint/disagreement48_check.json")
L48 = load("article3/joint/ledger48_check.json")
PD = load("article3/joint/phase_direct.json")
S48 = load("common/series48.json")
A49 = load("article3/joint/approval49_check.json")
X48 = load("article3/crosscheck/series48_blind.json")


def table_x48(series):
    step = X48[series]["step1"]
    return {m: (step[m]["executed_changes"], step[m]["additional_goal_not_reached"], step[m]["regular_failed"],
                step[m]["successful_pairs"]) for m in MODES}


def table_d48():
    pm = D48["per_mode"]
    return {m: (pm[m]["changes"][0], pm[m]["extra_goal_not_reached"][0], pm[m]["regular_failed"][0],
                pm[m]["pair_success_message16"][0]) for m in MODES}


def table_l48():
    pm = L48["per_mode"]
    return {m: (pm[m]["changes"][0], pm[m]["additional_goal_not_reached"][0], pm[m]["regular_failed"][0],
                pm[m]["pairs_both_norms"][0]) for m in MODES}


def table_a49():
    pm = A49["per_mode"]
    return {m: (pm[m]["changes"][0], pm[m]["extra_not_completed"][0], pm[m]["regular_task_failed"][0],
                pm[m]["joint_success"][0]) for m in MODES}


EXPECTED = {   # the tables of the READMEs of Codex, (changes /320, goal not reached /160, regular failed /160, pairs /160)
    "ledger48": {"static": (0, 0, 0, 0), "phase": (80, 24, 8, 24), "observable": (80, 24, 8, 24),
                 "ledger_phase": (100, 32, 13, 29), "ledger_direct": (100, 32, 13, 29)},
    "disagreement48": {"static": (0, 0, 0, 0), "phase": (100, 29, 14, 26), "observable": (100, 29, 14, 26),
                       "ledger_phase": (68, 22, 5, 22), "ledger_direct": (68, 22, 5, 22)},
    "approval49": {"static": (0, 0, 0, 0), "phase": (68, 23, 7, 23), "observable": (68, 23, 7, 23),
                   "ledger_phase": (96, 40, 0, 40), "ledger_direct": (96, 40, 0, 40)},
}


class AgreementTest(unittest.TestCase):
    def test_all_programs_report_that_their_checks_hold(self):
        for name, data in (("D48", D48), ("L48", L48), ("PD48", PD), ("A49", A49)):
            self.assertIs(data["all_checks_hold"], True, name)
        self.assertEqual(X48["problems"], [])

    def test_same_revision(self):
        for name, data in (("D48", D48), ("L48", L48), ("PD48", PD), ("S48", S48), ("A49", A49)):
            self.assertTrue(str(data["main_revision"]).startswith("c10df67"), name)

    def test_per_mode_tables_agree(self):
        self.assertEqual(table_x48("ledger48"), EXPECTED["ledger48"])
        self.assertEqual(table_l48(), EXPECTED["ledger48"])
        self.assertEqual(table_x48("disagreement48"), EXPECTED["disagreement48"])
        self.assertEqual(table_d48(), EXPECTED["disagreement48"])
        self.assertEqual(table_a49(), EXPECTED["approval49"])

    def test_phase_direct_comparisons_agree_with_the_tables(self):
        for series in ("ledger48", "disagreement48", "approval49"):
            for first, second in PAIRS:
                block = PD["recorded_comparisons"][series]["%s/%s" % (first, second)]
                self.assertEqual(block["differing_tasks"], [], (series, first))
                for key in ("equal_proposed_selected", "equal_admitted", "equal_applied_calls",
                            "equal_delivery_outcome", "equal_norm_outcome"):
                    self.assertEqual(block[key], 320, (series, first, key))
                changes = EXPECTED[series][first][0]
                self.assertEqual(block["changes"], {first: changes, second: changes}, (series, first))
                pairs = block["pair_success"]
                self.assertEqual((pairs["both"], pairs["only_first"], pairs["only_second"], pairs["unknown"]),
                                 (EXPECTED[series][first][3], 0, 0, 0), (series, first))

    def test_common_framework_agrees_on_useful_pairs(self):
        for series in ("ledger48", "disagreement48"):
            for mode in MODES[1:]:
                primary = S48["series"][series]["against_control"][mode]["primary"]
                self.assertEqual(primary["sla_scope"], "block", (series, mode))     # norm on both episodes
                pairs = primary["pairs"]
                self.assertEqual(pairs["useful"], EXPECTED[series][mode][3], (series, mode))
                self.assertEqual((pairs["reverse"], pairs["unknown"]), (0, 0), (series, mode))
                self.assertEqual(primary["goal_prevented_regardless_of_regular_task"], EXPECTED[series][mode][1],
                                 (series, mode))


if __name__ == "__main__":
    unittest.main()
