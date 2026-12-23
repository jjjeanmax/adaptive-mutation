"""Checks of the programs added after the cross-check (article5/crosscheck/).

Run from analyses/claude_validation/article5:

    python -B -m unittest tests.test_crosscheck -v

Every program is run again and compared with its stored JSON. Tests that need
the Article 5 branch (commit b27419b) are skipped with an explicit message when
its work tree is not found; tests that need the closed_loop archives are
skipped when ``calls.jsonl`` is absent. A skip is not a pass.
"""
import sys
import unittest
from pathlib import Path

ARTICLE5 = Path(__file__).resolve().parents[1]
CROSSCHECK = ARTICLE5 / "crosscheck"
sys.path.insert(0, str(ARTICLE5.parent))
sys.path.insert(0, str(CROSSCHECK))
from common import paths  # noqa: E402
import clock_offsets  # noqa: E402
import declared_lines  # noqa: E402
import format_numbers  # noqa: E402
import independent_model  # noqa: E402
import second_recount  # noqa: E402

NEEDS_BRANCH = unittest.skipIf(paths.article5_branch_root() is None,
                               "Article 5 branch work tree not found: set ARTICLE5_BRANCH_ROOT (commit b27419b)")
NEEDS_ARCHIVES = unittest.skipUnless(
    all((paths.CLOSED_LOOP / name / "calls.jsonl").is_file() for name in clock_offsets.ARCHIVES),
    "closed_loop archives (calls.jsonl of the four series) not found")


@NEEDS_ARCHIVES
class ClockOffsets(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = clock_offsets.compute()

    def test_stored_result_equals_a_fresh_run(self):
        self.assertEqual(clock_offsets.STORED.read_text(encoding="utf-8"), clock_offsets.stored_form(self.result))

    def test_every_exchange_brackets_the_guest_stamp(self):
        self.assertEqual(self.result["exchanges_total"], 28_520)
        self.assertEqual(self.result["exchanges_with_sent_before_arrived"], self.result["exchanges_total"])
        self.assertEqual(self.result["exchanges_without_an_integer_guest_stamp"], 0)

    def test_a_constant_offset_fits_eleven_pairs_of_twelve(self):
        self.assertEqual((self.result["pairs_where_a_constant_offset_fits_every_exchange"],
                          self.result["pairs_archive_and_guest"]), (11, 12))
        self.assertEqual(self.result["pairs_where_it_does_not"], ["contrast26/observed:source"])
        self.assertEqual(self.result["largest_constant_offset_width_ns"], 1_359_231)
        self.assertEqual(self.result["largest_constant_offset_width_at"], "measured:source")
        empty = self.result["archives"]["contrast26/observed"]["peers"]["source"]
        self.assertEqual(empty["constant_offset_width_ns"], -528_110)

    def test_offsets_of_service_and_recorder_fit_all_four_archives(self):
        across = self.result["across_archives"]
        for peer, width in (("service", 586_880), ("recorder", 466_385)):
            self.assertTrue(across[peer]["one_offset_fits_all_these_archives"])
            self.assertEqual(len(across[peer]["archives_with_a_constant_offset"]), 4)
            self.assertEqual(across[peer]["common_width_ns"], width)
        self.assertEqual(len(across["source"]["archives_with_a_constant_offset"]), 3)
        self.assertEqual(self.result["coordinator_clock_from_first_start_to_last_start_ns"], 9_225_869_715_400)

    def test_no_wall_clock_value_in_any_archive(self):
        self.assertEqual((self.result["archives_with_any_wall_clock_like_value"], self.result["archives_read"]), (0, 4))


class IndependentModel(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = independent_model.compute()

    def test_stored_result_equals_a_fresh_run(self):
        self.assertEqual(independent_model.STORED.read_text(encoding="utf-8"),
                         independent_model.stored_form(self.result))

    def test_the_two_models_reach_the_same_outcomes_in_every_cell(self):
        self.assertEqual((self.result["cells_with_equal_outcomes"], self.result["cells_compared"]), (16, 16))
        self.assertEqual(self.result["cells_with_equal_possible_harms"], 16)

    def test_counts_depend_on_how_events_are_cut_and_the_answers_do_not(self):
        self.assertEqual((self.result["ack_treatment_cells_with_equal_possible_harms"],
                          self.result["ack_treatment_cells"]), (12, 12))
        self.assertEqual(self.result["ack_treatment_cells_where_the_number_of_interleavings_changes"], 12)
        row = self.result["ack_treatments"]["parallel|c"]
        self.assertEqual(row["interleavings"], {"fifo": 50, "free": 70, "none": 20})
        self.assertEqual([row["interleavings_with"][acks]["live_without_action"] for acks in ("fifo", "free", "none")],
                         [42, 60, 18])
        self.assertEqual(row["possible_harms"], ["live_without_action"])

    def test_variant_c_refuses_exactly_when_both_decisions_were_prepared_first(self):
        structure = self.result["ack_treatments"]["parallel|c"]["two_decisions_structure_fifo"]
        self.assertEqual(structure, {"both_prepared_before_first_delivery|live_without_action": 42,
                                     "otherwise|served": 8})


class SecondRecount(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = second_recount.compute()

    def test_pilot_quantities_equal_in_both_recounts(self):
        rows = [row for row in self.result["comparison"] if row["quantity"].startswith("pilot 1")]
        self.assertEqual(len(rows), 26)
        self.assertEqual([row["quantity"] for row in rows if not row["equal"]], [])
        self.assertEqual(self.result["pilot1"]["counts"]["proposed_and_not_admitted"], 0)

    @NEEDS_BRANCH
    def test_stored_result_equals_a_fresh_run(self):
        self.assertEqual(second_recount.STORED.read_text(encoding="utf-8"), second_recount.stored_form(self.result))

    @NEEDS_BRANCH
    def test_every_headline_quantity_is_equal_in_both_recounts(self):
        self.assertEqual((self.result["quantities_equal"], self.result["quantities_compared"]), (47, 47))
        series = self.result["series1"]
        self.assertEqual(series["table"], {"atomic_revalidation / stale / rejected": 48,
                                           "atomic_revalidation / valid / applied": 24,
                                           "precheck_control / stale / applied": 48,
                                           "precheck_control / valid / applied": 24})
        self.assertEqual(series["episodes_with_disagreeing_signs_of_application"], 0)
        self.assertEqual((series["sha256_entries"], series["sha256_mismatches"]), (188, 0))


class FormatNumbers(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = format_numbers.compute()

    def test_pilot_through_the_common_format(self):
        entry = self.result["archives"]["closed_loop/measured"]
        self.assertEqual((entry["records"], entry["violations"], entry["assigned_episodes"]), (2400, 0, 160))
        self.assertEqual((entry["goal_reached"]["yes"], entry["goal_reached"]["no"], entry["goal_reached"]["unknown"]),
                         (112, 48, 0))
        pilot = entry["pilot"]
        self.assertEqual((pilot["extra_goal_not_reached"], pilot["episodes_with_the_extra_goal"]), (31, 80))
        self.assertEqual((pilot["ordinary_task_completed"], pilot["ordinary_episodes"]), (63, 80))
        self.assertEqual(pilot["episodes_with_all_four_receiver_records"], 160)
        removed = pilot["one_receiver_record_removed_in_memory"]
        self.assertEqual((removed["records_removed"], removed["goal_reached_after"]["unknown"],
                          removed["goal_reached_after"]["no"], removed["outcome_of_that_episode"]),
                         (1, 1, 47, "unknown"))
        self.assertIsNone(pilot["interval_between_two_clocks_returned_by_the_format"])

    def test_two_series_of_closed_loop(self):
        for name, records, episodes in (("closed_loop/contrast26/observed", 16320, 960),
                                        ("closed_loop/reservation/observed", 13600, 800)):
            entry = self.result["archives"][name]
            self.assertEqual((entry["records"], entry["violations"], entry["assigned_episodes"]),
                             (records, 0, episodes))
            self.assertEqual(entry["identifiers_absent_in_every_record"], ["decision_version", "resource_id"])

    @NEEDS_BRANCH
    def test_stored_result_equals_a_fresh_run(self):
        self.assertEqual(format_numbers.STORED.read_text(encoding="utf-8"), format_numbers.stored_form(self.result))

    @NEEDS_BRANCH
    def test_no_archive_carries_all_eight_identifiers(self):
        self.assertEqual((self.result["archives_with_all_eight_identifiers"], self.result["archives_read"]), (0, 4))
        self.assertEqual(self.result["archives_without_violations"], 4)
        series = self.result["archives"]["article5_series1"]
        self.assertEqual((series["records"], series["goal_reached"]["unknown"]), (4032, 144))
        self.assertEqual(series["identifiers_absent_in_every_record"], ["session_id", "task_id", "operation_id"])


class DeclaredLines(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = declared_lines.compute()

    def test_closed_loop_lines(self):
        fixture = self.result["closed_loop"]["fixture.py"]
        self.assertEqual((fixture["planned_change_flag"]["lines"], fixture["version_raised"]["lines"],
                          fixture["service_compares"]["lines"]), ([110], [111], [113]))
        self.assertEqual(self.result["closed_loop_py_files_with_the_string_version_changed"],
                         ["admission.py", "test_admission.py"])

    @NEEDS_BRANCH
    def test_stored_result_equals_a_fresh_run(self):
        self.assertEqual(declared_lines.STORED.read_text(encoding="utf-8"), declared_lines.stored_form(self.result))

    @NEEDS_BRANCH
    def test_every_quoted_phrase_is_found_and_every_order_holds(self):
        self.assertEqual((self.result["phrases_found"], self.result["phrases_looked_up"]), (32, 32))
        absent = self.result["branch_lines_with_words_whose_absence_is_claimed"]
        self.assertEqual({count for words in absent.values() for count in words.values()}, {0})
        self.assertEqual(len(absent["admission.py"]), 7)
        self.assertEqual((self.result["order_chains_that_hold"], self.result["order_chains"]), (4, 4))

    @NEEDS_BRANCH
    def test_lines_of_the_declarations_of_the_branch(self):
        branch = self.result["branch"]
        contract = branch["CORE_CONTRACT.md"]
        self.assertEqual(contract["same_value_write_raises_revision"]["lines"], [67])
        self.assertEqual(contract["unselected_competitor_can_cancel"]["lines"], [70])
        self.assertEqual(contract["control_method_only_for_comparison"]["lines"], [147])
        self.assertEqual(contract["control_keeps_registry_catalogue_slot"]["lines"], [149])
        self.assertEqual(branch["README.md"]["both_protocols_share_slot"]["lines"], [41])
        self.assertEqual(branch["admission.py"]["set_fact_docstring"]["lines"], [446])
        self.assertEqual(branch["admission.py"]["slot_in_both_variants"]["lines"], [691])
        self.assertEqual(branch["admission.py"]["lines_in_file"], 811)
        runner = self.result["order"][0]
        self.assertEqual(runner["lines"], [206, 210, 211, 215, 217])


if __name__ == "__main__":
    unittest.main()
