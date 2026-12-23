"""Checks of the admission model (evidence kind: model).

Run from analyses/claude_validation/article5:

    python -B -m unittest tests.test_model -v

The tests assert what may be read from the model: whether a harm is possible or
impossible for a variant and a scenario, and the shortest order of events. The
counts of interleavings are pinned only where they record an equivalence (the
two-decision structure); they are not shares and are never compared between
variants.
"""
import sys
import unittest
from pathlib import Path

MODEL = Path(__file__).resolve().parents[1] / "model"
sys.path.insert(0, str(MODEL))
import admission_model as M  # noqa: E402
import run_model  # noqa: E402


class Model(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = M.run_all()
        cls.cell = {(c["scenario"], c["variant"]): c for c in cls.result["cells"]}

    def possible(self, scenario, variant, flag):
        return self.cell[(scenario, variant)]["possible"][flag]

    def test_stored_results_equal_a_fresh_run(self):
        stored = (MODEL / "results.json").read_text(encoding="utf-8")
        self.assertEqual(stored, run_model.stored_form(self.result))
        self.assertEqual((MODEL / "RESULTS.md").read_text(encoding="utf-8"), run_model.markdown(self.result))

    def test_enumeration_is_deterministic(self):
        self.assertEqual(run_model.stored_form(M.run_all()), run_model.stored_form(self.result))

    def test_generated_text_prints_no_share_of_interleavings(self):
        text = run_model.markdown(self.result)
        self.assertNotRegex(text, r"\d+ из \d+")
        self.assertNotIn("%", text)

    def test_possible_is_the_sign_of_the_count(self):
        for cell in self.result["cells"]:
            for flag in M.FLAGS:
                self.assertEqual(cell["possible"][flag], cell[flag] > 0)
                self.assertEqual(flag in cell["shortest"], cell[flag] > 0)

    def test_all_seven_faults_of_the_assignment_are_present(self):
        listed = [s["name"] for s in self.result["scenarios"] if s["in_assignment_list"]]
        self.assertEqual(listed, ["none", "task_change", "ack_lost", "reorder", "duplicate",
                                  "parallel", "expiry", "partial"])

    def test_without_fault_every_active_variant_applies_once(self):
        for variant in ("a", "b", "c"):
            cell = self.cell[("none", variant)]
            self.assertEqual((cell["interleavings"], cell["clean"]), (1, 1))
        self.assertTrue(self.possible("none", "d", "live_refused"))

    def test_change_between_check_and_use(self):
        for scenario in ("task_change", "expiry"):
            self.assertEqual([self.possible(scenario, v, "stale_apply") for v in "abcd"],
                             [True, True, False, False])

    def test_lost_acknowledgement_leaves_the_coordinator_uncertain_in_every_active_variant(self):
        for variant in ("a", "b", "c"):
            self.assertTrue(self.possible("ack_lost", variant, "undetermined_coordinator"))
            self.assertFalse(self.possible("ack_lost", variant, "silent_application"))

    def test_duplicate_is_the_event_one_decision_applied_twice(self):
        self.assertEqual([self.possible("duplicate", v, "same_decision_twice") for v in "abc"], [True, True, False])
        for variant in "abc":
            self.assertFalse(self.possible("duplicate", variant, "two_decisions_one_version"))
        self.assertFalse(self.possible("duplicate", "a_reg", "same_decision_twice"))
        self.assertTrue(self.possible("duplicate", "c_noreg", "undetermined_coordinator"))

    def test_parallel_tasks_are_the_event_two_decisions_on_one_version(self):
        self.assertEqual([self.possible("parallel", v, "two_decisions_one_version") for v in "abc"],
                         [True, True, False])
        self.assertEqual([self.possible("parallel", v, "live_refused") for v in "abc"], [False, True, True])
        for variant in "abc":
            self.assertFalse(self.possible("parallel", variant, "same_decision_twice"))
            self.assertFalse(self.possible("parallel", variant, "live_refused_unchanged"))

    def test_refusal_under_c_is_equivalent_to_both_prepared_before_the_first_application(self):
        structure = self.cell[("parallel", "c")]["two_decisions_structure"]
        both, other = structure["both_prepared_before_first_application"], structure["otherwise"]
        self.assertEqual(both["live_refused"], both["interleavings"])      # every such order ends in a refusal
        self.assertEqual(other["live_refused"], 0)                          # and no other order does
        self.assertEqual((both["interleavings"], other["interleavings"]), (42, 8))
        # under variant a the very same orders are the ones marked 'two decisions on one version'
        same = self.cell[("parallel", "a")]["two_decisions_structure"]["both_prepared_before_first_application"]
        self.assertEqual((same["interleavings"], same["two_decisions_one_version"]), (42, 42))
        # no order with both decisions prepared first is free of a harm mark in any active variant
        for variant in "abc":
            side = self.cell[("parallel", variant)]["two_decisions_structure"]
            self.assertEqual(side["both_prepared_before_first_application"]["without_any_harm_flag"], 0)

    def test_reordering_itself_adds_only_the_stale_after_newer_event(self):
        for variant, expected in (("a", True), ("b", True), ("c", False)):
            self.assertEqual(self.possible("reorder", variant, "stale_after_newer"), expected)
            self.assertFalse(self.possible("two_decisions_in_order", variant, "stale_after_newer"))
            # the stale application as such is possible with and without reordering alike
            self.assertEqual(self.possible("reorder", variant, "stale_apply"),
                             self.possible("two_decisions_in_order", variant, "stale_apply"))

    def test_partial_execution_is_invisible_in_all_journals(self):
        for variant in ("a", "b", "c"):
            self.assertTrue(self.possible("partial", variant, "silent_application"))
        self.assertTrue(self.possible("partial_then_retry", "c", "false_record"))
        self.assertFalse(self.possible("partial_then_retry", "c", "same_decision_twice"))
        self.assertTrue(self.possible("partial_then_retry", "a", "same_decision_twice"))

    def test_retry_after_lost_acknowledgement(self):
        self.assertTrue(self.possible("ack_lost_then_retry", "a", "same_decision_twice"))
        self.assertTrue(self.possible("ack_lost_then_retry", "b", "undetermined_coordinator"))
        self.assertEqual(self.cell[("ack_lost_then_retry", "c")]["clean"], 1)
        self.assertTrue(self.possible("ack_lost_then_retry", "c_noreg", "false_record"))

    def test_version_check_refuses_a_live_task_when_only_the_counter_moved(self):
        self.assertEqual([self.possible("touch", v, "live_refused_unchanged") for v in "abc"], [False, True, True])
        self.assertEqual([self.possible("other_task_change", v, "live_refused") for v in "abc"],
                         [False, False, False])

    def test_keeping_configuration_never_applies(self):
        for scenario in M.SCENARIOS:
            cell = self.cell[(scenario.name, "d")]
            self.assertEqual((cell["stale_apply"], cell["same_decision_twice"], cell["two_decisions_one_version"],
                              cell["some_valid_application"]), (0, 0, 0, 0))

    def test_invariants(self):
        by = {name: info["by_variant"] for name, info in self.result["invariants"].items()}
        for name in ("no_stale_application", "no_stale_application_after_a_newer_one",
                     "no_decision_applied_twice", "one_change_per_resource_version"):
            self.assertTrue(by[name]["c"]["holds_in_all_scenarios"], name)      # by construction
            self.assertFalse(by[name]["a"]["holds_in_all_scenarios"], name)
            self.assertFalse(by[name]["b"]["holds_in_all_scenarios"], name)
        self.assertEqual(by["no_decision_applied_twice"]["b"]["violated_in"], ["duplicate"])
        self.assertEqual(by["one_change_per_resource_version"]["a"]["violated_in"],
                         ["two_decisions_in_order", "reorder", "parallel"])
        # the version check does not give knowledge of the outcome, and it costs refusals
        self.assertFalse(by["coordinator_knows_outcome"]["c"]["holds_in_all_scenarios"])
        self.assertFalse(by["journals_know_outcome"]["c"]["holds_in_all_scenarios"])
        self.assertFalse(by["live_task_is_served"]["c"]["holds_in_all_scenarios"])
        self.assertEqual(by["live_task_is_served"]["c"]["violated_in"], ["touch", "parallel"])
        self.assertFalse(by["no_false_refusal_record"]["c"]["holds_in_all_scenarios"])
        self.assertEqual(by["no_false_refusal_record"]["c"]["violated_in"], ["partial_then_retry"])

    def test_shortest_counterexamples_end_at_the_violation(self):
        by = self.result["invariants"]["no_stale_application"]["by_variant"]
        for variant in ("a", "b"):
            trace = by[variant]["shortest_counterexample"]["trace"]
            self.assertLessEqual(len(trace), 4)
            self.assertIn("[stale]", trace[-1])
        twice = self.result["invariants"]["no_decision_applied_twice"]["by_variant"]["a"]
        self.assertIn("[the same decision a second time]", twice["shortest_counterexample"]["trace"][-1])
        two = self.result["invariants"]["one_change_per_resource_version"]["by_variant"]["a"]
        self.assertIn("[second decision on one resource version]", two["shortest_counterexample"]["trace"][-1])

    def test_flag_counts_never_exceed_the_number_of_interleavings(self):
        for cell in self.result["cells"]:
            for flag in M.FLAGS:
                self.assertLessEqual(cell[flag], cell["interleavings"])
            self.assertLessEqual(cell["live_refused_unchanged"], cell["live_refused"])
            self.assertLessEqual(cell["stale_after_newer"], cell["stale_apply"])
            self.assertGreaterEqual(cell["interleavings"], 1)


if __name__ == "__main__":
    unittest.main()
