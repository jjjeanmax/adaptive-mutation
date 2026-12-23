"""Recount of existing archives and comparison of the model with the real code.

Run from analyses/claude_validation/article5:

    python -B -m unittest tests.test_existing -v

Tests that need the Article 5 branch (commit b27419b) are skipped with an
explicit message when its work tree is not found. A skip is not a pass.
"""
import sys
import unittest
from pathlib import Path

ARTICLE5 = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ARTICLE5.parent))
sys.path.insert(0, str(ARTICLE5 / "recount"))
sys.path.insert(0, str(ARTICLE5 / "model"))
from common import paths  # noqa: E402
import json  # noqa: E402
import platform  # noqa: E402

import recount_existing  # noqa: E402
import check_against_code  # noqa: E402

NEEDS_BRANCH = unittest.skipIf(paths.article5_branch_root() is None,
                               "Article 5 branch work tree not found: set ARTICLE5_BRANCH_ROOT (commit b27419b)")


class PilotRecount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pilot = recount_existing.recount_pilot(paths.CLOSED_LOOP / "measured")

    def test_archive_matches_its_index(self):
        self.assertEqual(self.pilot["files_matching_index_sha256"], self.pilot["files_in_index"])

    def test_83_of_90_and_7_refused_on_version_change(self):
        counts = self.pilot["counts"]
        self.assertEqual(counts["assigned_episodes"], 160)
        self.assertEqual(counts["permitted_changes"], 90)
        self.assertEqual(counts["executed_changes"], 83)
        self.assertEqual(counts["permitted_but_refused_at_service"], 7)
        self.assertEqual((counts["port_changes"], counts["route_changes"]), (56, 27))
        self.assertEqual(counts["executed_without_permission"], 0)
        self.assertEqual(counts["refused_and_plan_had_version_change"], 7)
        self.assertEqual({row["block"] for row in self.pilot["refused_rows"]}, {8})
        self.assertEqual(self.pilot["executed_kinds"], {"aE port": 56, "aS route": 27})

    def test_the_cause_of_the_seven_non_executions_is_derived_not_recorded(self):
        # the service journal has no reason field; the cause is derived from version and age
        self.assertEqual(self.pilot["service_apply_answers_with_a_reason_field"], 0)
        self.assertNotIn("reason", self.pilot["keys_of_service_apply_answers"])
        self.assertEqual(self.pilot["derived_cause_of_non_execution_at_service"], {"version_differs": 7})
        self.assertEqual(self.pilot["blocks"], {"planned_version_change": {"8": 16},
                                                "permitted_but_not_executed": {"8": 7}})

    def test_the_coordinator_refused_none_of_the_90_proposed_changes(self):
        counts = self.pilot["counts"]
        self.assertEqual((counts["proposed_changes"], counts["proposed_and_refused_by_coordinator"]), (90, 0))
        self.assertEqual(self.pilot["entry_reasons_at_coordinator"], {"admitted": 90, "hold": 70})
        # its second read still returned the old version in every episode with the planned change
        self.assertEqual(counts["episodes_with_planned_version_change"], 16)
        self.assertEqual(counts["planned_version_change_and_second_read_still_old_version"], 16)
        self.assertEqual(self.pilot["versions_prepare_check_apply"],
                         {"planned_version_change": {"1,1,2": 16}, "no_planned_version_change": {"1,1,1": 144}})
        self.assertEqual((counts["planned_version_change_and_permitted"],
                          counts["planned_version_change_and_executed"]), (7, 0))

    def test_timing_of_the_pilot(self):
        timing = self.pilot["timing_ns"]
        row = timing["estimate_issued_to_apply_sent"]
        self.assertEqual((row["n"], row["median"], row["p95_nearest_rank"], row["max"]),
                         (160, 3_795_650, 6_550_400, 42_679_600))
        row = timing["apply_sent_to_apply_arrived"]
        self.assertEqual((row["median"], row["max"]), (3_276_850, 45_192_500))
        # the two ages compared with 250 ms are different intervals
        self.assertEqual(timing["prepare_sent_to_decision_at__age_checked_by_coordinator"]["max"], 77_269_700)
        self.assertEqual(timing["service_age_on_service_clock"]["max"], 49_640_600)
        self.assertLess(timing["prepare_sent_to_decision_at__age_checked_by_coordinator"]["max"],
                        self.pilot["age_limit_ns"])
        seven = self.pilot["timing_ns_of_the_permitted_but_not_executed"]
        self.assertEqual((seven["service_age_on_service_clock"]["min"], seven["service_age_on_service_clock"]["max"]),
                         (6_883_504, 9_342_241))
        self.assertEqual((seven["prepare_sent_to_decision_at__age_checked_by_coordinator"]["min"],
                          seven["prepare_sent_to_decision_at__age_checked_by_coordinator"]["max"]),
                         (25_204_300, 39_566_800))


class SummaryDefinitions(unittest.TestCase):
    def test_median_of_an_even_list_is_the_mean_of_the_two_middle_values(self):
        self.assertEqual(recount_existing.median([1, 2, 3, 10]), 2.5)
        self.assertEqual(recount_existing.median([1, 2, 4, 10]), 3)
        self.assertEqual(recount_existing.median([5, 1, 3]), 3)

    def test_p95_is_the_nearest_rank(self):
        values = list(range(1, 161))
        self.assertEqual(recount_existing.summary(values)["p95_nearest_rank"], 152)     # ceil(0.95 * 160)
        self.assertEqual(recount_existing.summary([7])["p95_nearest_rank"], 7)

    def test_the_run_environment_is_read_from_the_interpreter(self):
        environment = recount_existing.run_environment()
        self.assertEqual(environment["platform_system"], platform.system())
        self.assertEqual(environment["python"], platform.python_version())


@NEEDS_BRANCH
class Series1Recount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.series = recount_existing.recount_series1(paths.series1_zip())

    def test_integrity(self):
        self.assertEqual(self.series["episode_files"], 144)
        self.assertEqual(self.series["planned_episodes"], 144)
        self.assertEqual(self.series["episode_files_with_sha256_not_in_SHA256_json"], 0)
        self.assertTrue(self.series["archive_sha256_listed_in_MANIFEST"])

    def test_48_of_48(self):
        headline = self.series["headline"]
        self.assertEqual(headline["stale_decisions_assigned_to_method"], 48)
        self.assertEqual(headline["stale_decisions_rejected_by_method"], 48)
        self.assertEqual(headline["stale_decisions_applied_by_method"], 0)
        self.assertEqual(headline["stale_decisions_assigned_to_control"], 48)
        self.assertEqual(headline["stale_decisions_applied_by_control"], 48)
        self.assertEqual(headline["valid_decisions_assigned_to_method"], 24)
        self.assertEqual(headline["valid_decisions_applied_by_method"], 24)
        self.assertEqual(headline["valid_decisions_rejected_by_method"], 0)

    def test_my_reading_of_staleness_equals_the_design_in_every_episode(self):
        for cell in self.series["by_condition_and_protocol"].values():
            self.assertEqual(cell["my_stale_equals_design"], cell["assigned"])
            self.assertEqual(cell["assigned"], 12)

    def test_ordinary_requests(self):
        for protocol in ("precheck_control", "atomic_revalidation"):
            row = self.series["ordinary_requests"][protocol]
            self.assertEqual((row["assigned"], row["correct_and_timely"], row["missed"]), (1440, 1428, 0))

    def test_the_series_tests_the_sequential_case(self):
        # the change of the basis is completed before the reference read and the validation in every episode
        self.assertEqual(self.series["order_of_programmed_events"],
                         {"change_completed_before_reference_read_before_validation": 144, "episodes": 144})
        timing = self.series["timing_ns"]
        row = timing["prepared_to_validated"]
        self.assertEqual((row["n"], row["min"], row["median"], row["max"]),
                         (144, 119_599_995, 129_175_609.5, 142_206_953))
        row = timing["prepared_to_change_started"]
        self.assertEqual((row["min"], row["median"], row["max"]), (119_273_203, 128_757_325, 129_217_712))
        row = timing["change_completed_to_validated"]
        self.assertEqual((row["min"], row["median"], row["max"]), (114_783, 157_482.5, 2_124_200))

    def test_no_rejection_of_the_series_has_the_counter_as_its_only_reason(self):
        self.assertEqual(self.series["rejections_with_the_single_reason_read_versions_changed"], 0)
        self.assertEqual(sum(self.series["rejection_reasons_in_receipts"].values()), 48)

    def test_no_goal_and_no_recipient_in_any_episode(self):
        self.assertEqual(self.series["goal_or_recipient_in_episode_files"],
                         {"episodes": 144, "with_a_key_naming_goal_or_recipient": 0,
                          "with_such_a_word_anywhere_in_the_text": 0})

    def test_the_plan_declares_registry_and_slot_for_the_control_variant(self):
        declared = self.series["declared_common_controls_of_the_control_variant"]
        self.assertIn("committed-id registry", declared)
        self.assertIn("one shared execution slot", declared)
        self.assertTrue(self.series["declared_common_controls_equal_in_both_variants"])

    def test_stored_recount_equals_a_fresh_run(self):
        stored = json.loads((ARTICLE5 / "recount" / "recount.json").read_text(encoding="utf-8"))
        # the block that describes the machine of the stored run is not a function of the archives
        environment = stored.pop("recount_run")
        self.assertEqual(sorted(environment), ["platform", "platform_system", "python"])
        fresh = json.loads(recount_existing.stored_form(recount_existing.compute()))
        self.assertEqual(stored, fresh)
        self.assertNotIn("platform", stored["article5_series1"])     # only the series' own platform, under its name
        self.assertIn("series_platform_copied_from_attempt_json", stored["article5_series1"])


@NEEDS_BRANCH
class ModelAgainstRealCode(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = check_against_code.compute()

    def test_real_commit_agrees_with_model_c_in_every_scenario(self):
        rows = [r for r in self.result["comparisons"] if r["model_variant"] == "c"]
        self.assertEqual(len(rows), 8)
        self.assertTrue(all(r["agree"] for r in rows), [r["scenario"] for r in rows if not r["agree"]])

    def test_real_control_differs_from_model_a_exactly_where_it_keeps_slot_and_register(self):
        rows = [r for r in self.result["comparisons"] if r["model_variant"] == "a" and not r["agree"]]
        self.assertEqual(sorted((r["scenario"], "confirmation" in r["real_call"]) for r in rows),
                         [("duplicate", False), ("duplicate", True), ("parallel", False), ("reorder", False)])
        self.assertEqual((self.result["agreements"], self.result["comparisons_total"]), (15, 19))
        self.assertEqual(self.result["by_real_call"]["control_vs_model_a"]["outcome_agrees"], 7)
        self.assertEqual(self.result["by_real_call"]["control_vs_model_a"]["compared"], 11)

    def test_in_two_of_eight_scenarios_the_real_commit_refuses_through_the_slot(self):
        row = self.result["by_real_call"]["commit_vs_model_c"]
        self.assertEqual((row["compared"], row["outcome_agrees"]), (8, 8))
        self.assertEqual(row["refused_by_the_slot_absent_from_the_model"], ["parallel", "reorder"])
        self.assertEqual(row["outcome_agrees_and_no_refusal_by_the_slot"], 6)

    def check(self, start):
        return next(r for r in self.result["code_only_checks"] if r["check"].startswith(start))["observed"]

    def test_a_refusal_is_not_final_a_new_decision_is_prepared_and_applied(self):
        observed = self.check("after the refusal on the counter alone")
        self.assertEqual((observed["new_prepare_status"], observed["receipt_status"], observed["applications"]),
                         ("prepared", "applied_pending_observation", 1))

    def test_a_same_value_write_refuses_only_for_a_fact_that_was_read(self):
        read = self.check("a fact from the read set")
        self.assertEqual((read["receipt_status"], read["reasons"], read["changed_versions"]),
                         ("rejected", ["read_versions_changed"], ["task.t1.open"]))
        self.assertEqual(self.check("a fact outside the read set")["receipt_status"], "applied_pending_observation")
        self.assertEqual(self.check("control variant, one ordinary error")["receipt_status"],
                         "applied_pending_observation")

    def test_a_decision_prepared_before_another_is_applied_is_refused_and_a_new_one_is_applied(self):
        confirmed = self.check("real commit, D2 prepared before D1 is applied, D1 confirmed")
        self.assertEqual(confirmed["D2"]["reasons"], ["read_versions_changed"])
        self.assertEqual(confirmed["D2"]["changed_versions"], ["@busy", "config.binding"])
        self.assertEqual((confirmed["D3_prepare_status"], confirmed["D3"]["receipt_status"], confirmed["applications"]),
                         ("prepared", "applied_pending_observation", 2))
        waiting = self.check("real commit, D2 prepared before D1 is applied, D1 not confirmed")
        self.assertEqual(waiting["D2"]["reasons"], ["execution_scope_busy"])
        self.assertEqual((waiting["D3_prepare_status"], waiting["D3"], waiting["applications"]), ("hold", None, 1))

    def test_counter_only_change_refuses_a_still_admissible_action(self):
        row = next(r for r in self.result["code_only_checks"] if r["check"].startswith("one ordinary error"))
        self.assertEqual(row["observed"]["receipt_status"], "rejected")
        self.assertEqual(row["observed"]["reasons"], ["read_versions_changed"])
        self.assertGreaterEqual(row["observed"]["remaining"], row["observed"]["forecast_error_bound"])

    def test_missing_confirmation_blocks_later_decisions(self):
        row = self.result["code_only_checks"][0]
        self.assertEqual(row["observed"]["second_prepare_status"], "hold")
        self.assertIn("execution_scope_busy", row["observed"]["candidate_reasons"])

    def test_stored_comparison_equals_a_fresh_run(self):
        stored = (ARTICLE5 / "model" / "code_check.json").read_text(encoding="utf-8")
        self.assertEqual(stored, check_against_code.stored_form(self.result))


if __name__ == "__main__":
    unittest.main()
