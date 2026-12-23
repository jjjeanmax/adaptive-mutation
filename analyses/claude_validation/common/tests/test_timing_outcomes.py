"""timing_outcomes.py: rules on invented rows, then the stored result against a new recount.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_timing_outcomes -v

The class Rules needs no archive.  The class Stored reads timing_outcomes.json and
TIMING_OUTCOMES.md.  The class Recount reads the archives read-only; when a series is not found
(CV_MAIN_ROOT, ARTICLE4_LAB or ARTICLE4_BRANCH_ROOT, ARTICLE5_BRANCH_ROOT or the sibling work trees) it is skipped with a
message, and a skip is not a pass.  Evidence kind of every number checked here: recount of old
logs.  Nothing is measured and nothing is written.
"""
import json
import re
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import timing_outcomes as M  # noqa: E402

MS = 1_000_000
START = 1_000 * MS


def receipts(complete_at_slot=None, slots=(1, 2, 3, 4), last_arrival_ms=40, failed_work=()):
    """Rows of one invented task: assignment at START, one receipt per slot, 10 ms apart."""
    rows = {"call:source:next": [(1, {"sent": START})], "recorder:receipt": [], "call:recorder:receipt": [],
            "service:step": []}
    count = 0
    for index, slot in enumerate(slots):
        count = min(count + 1, 3)
        complete = complete_at_slot is not None and slot >= complete_at_slot
        answer = {"slot": slot, "complete": complete, "count": count}
        arrived = START + (last_arrival_ms - 10 * (len(slots) - 1 - index)) * MS
        rows["recorder:receipt"].append((slot, {"answer": answer}))
        rows["call:recorder:receipt"].append((slot, {"arrived": arrived, "reply": {"answer": answer}}))
        rows["service:step"].append((slot, {"answer": {"row": {
            "slot": slot, "work": {"status": 503 if slot in failed_work else 200, "total": MS}}}}))
    return rows


def task(policy, block, extra, operation, session, applied="a0", series="invented", case=None, **outcome):
    rows = receipts(**outcome)
    rows["decision"] = [(1, {"at": START + 5 * MS, "candidate": applied,
                             "entry": {"action": applied, "reason": "admitted"}}, "issued.jsonl")]
    rows["call:service:apply"] = [(1, {"sent": START + 6 * MS, "arrived": START + 9 * MS,
                                       "inputs": {"action": applied}})]
    rows["service:apply"] = [(1, {"stamp": 77 * MS, "answer": {"applied": applied, "age": 3 * MS}})]
    plan = {"policy": policy, "block": block, "extra": extra,
            "identity": {"operation": operation, "session": session, "task": operation + "-task"}}
    if case is not None:
        plan["case"] = case
    return {"plan": plan, "rows": rows, "series": series}


class Rules(unittest.TestCase):
    """No archive needed."""

    def test_statistics_of_an_odd_count(self):
        self.assertEqual(M.stat([5, 1, 3]), {"n": 3, "min": 1, "median_low": 3, "median_high": 3, "median_x2": 6,
                                             "max": 5, "negative": 0})
        self.assertEqual(M.stat([7])["median_low"], 7)

    def test_statistics_of_an_even_count_keep_both_middle_values(self):
        block = M.stat([4, 1, 3, 2])
        self.assertEqual((block["n"], block["min"], block["median_low"], block["median_high"], block["median_x2"],
                          block["max"]), (4, 1, 2, 3, 5, 4))

    def test_statistics_of_nothing_negative_values_and_inexact_input(self):
        self.assertEqual(M.stat([]), {"n": 0})
        block = M.stat([-5, 2])
        self.assertEqual((block["min"], block["negative"], block["n"]), (-5, 1, 2))
        for bad in ([1.0, 2], [True, 2]):
            with self.assertRaises(TypeError):
                M.stat(bad)

    def test_an_interval_without_one_of_its_stamps_is_absent_not_computed(self):
        clocks = {"a": "one", "b": "one"}
        self.assertEqual(M.span({"a": 10, "b": 25}, "a", "b", clocks), 15)
        self.assertEqual(M.span({"a": 25, "b": 10}, "a", "b", clocks), -15)
        self.assertIsNone(M.span({"a": 10, "b": None}, "a", "b", clocks))
        self.assertIsNone(M.span({"b": 10}, "a", "b", clocks))
        self.assertEqual(M.collect_intervals([{"x": None}, {"x": None}], ["x"]), {"x": {"n": 0}})

    def test_an_interval_over_two_clocks_is_refused(self):
        with self.assertRaises(ValueError):
            M.span({"a": 1, "b": 2}, "a", "b", {"a": "coordinator", "b": "service"})
        with self.assertRaises(ValueError):
            M.span({"a": 1, "b": 2}, "a", "b", {"a": "coordinator"})
        with self.assertRaises(ValueError):
            M.one_clock("check_reply_arrived", "service_apply_stamp", M.CLOSED_LOOP_CLOCKS)
        for name, clock, start, end in M.CLOSED_LOOP_INTERVALS:
            self.assertEqual(M.one_clock(start, end, M.CLOSED_LOOP_CLOCKS), clock, name)
        for name, start, end in M.ARTICLE4_INTERVALS:
            self.assertEqual(M.one_clock(start, end, M.ARTICLE4_CLOCKS), M.HOST4, name)
        for name, start, end in M.ARTICLE5_INTERVALS:
            self.assertEqual(M.one_clock(start, end, M.ARTICLE5_CLOCKS), M.ARTICLE5_CLOCK, name)
        # article 4: the check and the execution are each read by one process of the host
        self.assertEqual(M.article4_readers("decision_start_ns", "decision_ns"), M.RUNNER)
        self.assertEqual(M.article4_readers("mutation_start", "mutation_end"), M.SERVICE4)
        self.assertTrue(M.article4_readers("decision_ns", "mutation_start").startswith("two processes of one host"))

    def test_outcome_reached_and_not_reached(self):
        identity = {"operation": "o", "session": "s", "task": "t"}
        reached = M.task_outcome(receipts(complete_at_slot=3), identity)
        self.assertEqual((reached["complete"], reached["background_requests"], reached["background_failed"]),
                         ("yes", 4, 0))
        missed = M.task_outcome(receipts(failed_work=(2,)), identity)
        self.assertEqual((missed["complete"], missed["elapsed_ns"], missed["background_failed"]),
                         ("no", 40 * MS, 1))

    def test_outcome_late_or_with_a_missing_receipt_is_unknown(self):
        identity = {"operation": "o", "session": "s", "task": "t"}
        late = receipts(complete_at_slot=4, last_arrival_ms=3001)
        self.assertEqual(M.task_outcome(late, identity)["complete"], "unknown")
        self.assertEqual(M.task_outcome(receipts(last_arrival_ms=3001), identity)["complete"], "unknown")
        self.assertEqual(M.task_outcome(receipts(last_arrival_ms=3000), identity)["complete"], "no")
        three = receipts(slots=(1, 2, 3))
        self.assertEqual(M.task_outcome(three, identity)["complete"], "unknown")
        no_start = receipts(complete_at_slot=3)
        no_start["call:source:next"] = []
        self.assertEqual(M.task_outcome(no_start, identity)["complete"], "unknown")

    def test_outcome_contradicted_by_the_receiver_database_is_unknown(self):
        identity = {"operation": "o", "session": "s", "task": "t"}
        rows = receipts(complete_at_slot=3)
        agrees = {"reservations": {"o": ("s", "t", "box")},
                  "stored": {"box": [(1, "f1"), (2, "f2"), (3, "f3"), (4, None)]}}
        self.assertEqual(M.task_outcome(rows, identity, agrees)["complete"], "yes")
        fewer = {"reservations": {"o": ("s", "t", "box")}, "stored": {"box": [(1, "f1"), (2, "f2"), (3, None)]}}
        self.assertEqual(M.task_outcome(rows, identity, fewer)["complete"], "unknown")
        other = {"reservations": {"o": ("another session", "t", "box")}, "stored": agrees["stored"]}
        self.assertEqual(M.task_outcome(rows, identity, other)["complete"], "unknown")

    def test_a_policy_task_is_paired_with_the_control_task_of_the_same_planned_block(self):
        eps = [task("policy", 1, True, "a", "s1", applied="aS"),          # goal task, change applied, not reached
               task("control", 1, True, "b", "s2", complete_at_slot=3),   # the same block, goal reached
               task("policy", 1, False, "c", "s1", complete_at_slot=3),   # regular task, kept, completed
               task("control", 1, False, "d", "s2", complete_at_slot=3)]
        out = M.paired_outcomes(eps, "control", ("block", "extra"))
        goal = out["policy"]["groups"]["goal_task/change_applied"]
        self.assertEqual((goal["blocks"], goal["under_policy"]["no"], goal["in_control"]["yes"],
                          goal["pairs"]["policy_no_control_yes"], goal["control_in_another_session"]), (1, 1, 1, 1, 1))
        regular = out["policy"]["groups"]["regular_task/configuration_kept"]
        self.assertEqual((regular["blocks"], regular["pairs"]["policy_yes_control_yes"]), (1, 1))
        self.assertEqual(out["policy"]["groups"]["goal_task/configuration_kept"]["blocks"], 0)
        self.assertTrue(out["control"]["is_control"])

    def test_no_pair_is_formed_across_planned_blocks(self):
        eps = [task("policy", 1, True, "a", "s1", applied="aS"),
               task("control", 2, True, "b", "s2", complete_at_slot=3)]
        cell = M.paired_outcomes(eps, "control", ("block", "extra"))["policy"]["groups"]["goal_task/change_applied"]
        self.assertEqual((cell["in_control"]["missing"], cell["in_control"]["yes"],
                          cell["pairs"]["with_unknown_or_missing"]), (1, 0, 1))
        self.assertEqual(sum(cell["pairs"].values()), 1)
        same_number = [task("policy", 1, True, "a", "s1", case="x"),
                       task("control", 1, True, "b", "s2", case="y", complete_at_slot=3)]
        cell = M.paired_outcomes(same_number, "control", ("block", "case", "extra"))["policy"]["groups"][
            "goal_task/configuration_kept"]
        self.assertEqual((cell["in_control"]["missing"], cell["pairs"]["with_unknown_or_missing"]), (1, 1))
        role = [task("policy", 1, True, "a", "s1"), task("control", 1, False, "b", "s2", complete_at_slot=3)]
        cell = M.paired_outcomes(role, "control", ("block", "extra"))["policy"]["groups"]["goal_task/configuration_kept"]
        self.assertEqual(cell["in_control"]["missing"], 1)

    def test_pairing_refuses_two_series_and_two_tasks_in_one_cell(self):
        mixed = [task("policy", 1, True, "a", "s1", series="first"),
                 task("control", 1, True, "b", "s2", series="second", complete_at_slot=3)]
        with self.assertRaises(ValueError):
            M.paired_outcomes(mixed, "control", ("block", "extra"))
        twice = [task("policy", 1, True, "a", "s1"), task("policy", 1, True, "b", "s1")]
        with self.assertRaises(ValueError):
            M.paired_outcomes(twice, "control", ("block", "extra"))

    def test_a_change_refused_by_the_service_counts_as_configuration_kept(self):
        refused = task("policy", 1, True, "a", "s1", applied="a0")
        refused["rows"]["call:service:apply"][0][1]["inputs"]["action"] = "aE"
        out = M.paired_outcomes([refused, task("control", 1, True, "b", "s2")], "control", ("block", "extra"))
        cell = out["policy"]["groups"]["goal_task/configuration_kept"]
        self.assertEqual((cell["blocks"], cell["change_requested_but_refused_by_the_service"]), (1, 1))

    def test_closed_loop_task_keeps_recorded_stamps_only(self):
        rows = task("policy", 1, True, "a", "s1", applied="aS")["rows"]
        rows["call:service:check"] = [(1, {"sent": START + 2 * MS, "arrived": START + 4 * MS})]
        result = M.closed_loop_task(rows)
        self.assertEqual(result["class"], "change_applied")
        self.assertEqual(result["intervals"]["service_state_query_round_trip"], 2 * MS)
        self.assertEqual(result["intervals"]["choice_stamp_to_apply_request"], MS)
        self.assertEqual(result["intervals"]["apply_round_trip"], 3 * MS)
        self.assertEqual(result["intervals"]["service_age_at_apply_entry"], 3 * MS)
        self.assertIsNone(result["intervals"]["estimator_call"])
        self.assertIsNone(result["intervals"]["service_check_reply_to_apply_reply"])
        self.assertFalse(result["order_holds"])

    def test_article4_window_and_article5_episode_leave_absent_stamps_absent(self):
        window = M.article4_window({
            "action": "a0", "decision_ns": 100, "selector_duration_ms": 0.25, "spec": {"policy": "full"},
            "server": {"events": [{"seq": 1, "event": "mutation_start", "monotonic_ns": 130},
                                  {"seq": 2, "event": "mutation_end", "monotonic_ns": 150}]}})
        self.assertEqual(window["class"], "configuration_kept_a0")
        self.assertIsNone(window["intervals"]["decision_start_to_decision_end"])
        self.assertEqual(window["intervals"]["selector_duration_field"], 250_000)
        self.assertEqual(window["intervals"]["mutation_start_to_mutation_end"], 20)
        self.assertIsNone(window["intervals"]["mutation_end_to_ready"])
        episode = M.article5_episode({
            "protocol": "atomic_revalidation", "prepared": {"ticket": {"prepared_ns": 10}},
            "reference_before_apply_ns": 50, "receipt": {"status": "rejected", "validated_ns": 60},
            "coordinator_audit": [{"kind": "prepared", "at_ns": 20}, {"kind": "rejected", "at_ns": 75}]})
        self.assertEqual(episode["group"], "atomic_revalidation/rejected")
        self.assertEqual(episode["intervals"]["validated_to_rejection_recorded"], 15)
        for name in ("mutation_started_to_applied", "validated_to_applied", "applied_to_observed",
                     "reference_before_apply_to_mutation_started"):
            self.assertIsNone(episode["intervals"][name], name)

    def test_a_summary_side_without_a_recorded_interval_says_why(self):
        empty = M.summary_side([M.summary_item("x", "a", "b", M.COORDINATOR, {"n": 0}, "invented")],
                               missing="end_of_admission")
        self.assertEqual((empty["recorded"], empty["missing_stamp"]), ([], "end_of_admission"))
        self.assertEqual(M.summary_cell(empty), "пробел")
        rejected = M.summary_side([], absent="rejected_before_execution")
        self.assertEqual(M.summary_cell(rejected), "не исполнялось")
        full = M.summary_side([M.summary_item("x", "a", "b", M.COORDINATOR, M.stat([1500, -20, 7]), "invented")])
        self.assertEqual(M.summary_cell(full), "`x` [К] 3: −20; 7; 1\u00a0500")

    def test_the_comparison_with_stored_results_reports_a_planted_difference(self):
        def cell(blocks, **under):
            base = M.empty_cell()
            base["blocks"] = blocks
            base["under_policy"].update(under)
            return base

        def outcomes(goal_not_reached):
            groups = {"regular_task/change_applied": cell(16, no=8), "goal_task/configuration_kept": cell(96, yes=96),
                      "goal_task/change_applied": cell(64, no=goal_not_reached),
                      "regular_task/configuration_kept": cell(144, yes=144)}
            return {"contrast26": {"available": True, "policies": {"phase": {"groups": groups}}}}

        same = M.digest(M.cells_against_document(outcomes(24)), "invented", M.KIND_DOCUMENT)
        self.assertEqual((same["cells_compared"], same["equal"], same["different"]), (6, 6, []))
        planted = M.digest(M.cells_against_document(outcomes(23)), "invented", M.KIND_DOCUMENT)
        self.assertEqual((planted["cells_compared"], planted["equal"]), (6, 5))
        self.assertEqual([(row["item"], row["mine"], row["stored"]) for row in planted["different"]],
                         [("phase: of them goal not reached", 23, 24)])


def stored():
    if not M.STORED.is_file():
        raise unittest.SkipTest("timing_outcomes.json is absent, nothing compared")
    return json.loads(M.STORED.read_text(encoding="utf-8"))


def walk(value, path=""):
    if isinstance(value, dict):
        for key, inner in value.items():
            yield path + "/" + key, key, inner
            yield from walk(inner, path + "/" + key)
    elif isinstance(value, list):
        for index, inner in enumerate(value):
            yield from walk(inner, path + "/" + str(index))


class Stored(unittest.TestCase):
    """The stored result and the document; no archive is read."""

    @classmethod
    def setUpClass(cls):
        cls.result = stored()
        cls.series = cls.result["outcomes_by_plan_role_NOT_AVAILABLE_TO_CONTROLLER"]["series"]

    def cells(self, series, policy, role, kind):
        cell = self.series[series]["policies"][policy]["groups"][role + "/" + kind]
        return (cell["under_policy"]["yes"], cell["in_control"]["yes"], cell["blocks"])

    def test_key_numbers_of_the_outcomes(self):
        self.assertEqual(self.result["outcomes_by_plan_role_NOT_AVAILABLE_TO_CONTROLLER"]["label"],
                         "расчёт с эталонной ролью, контроллеру недоступно")
        for policy in ("phase", "observable"):
            self.assertEqual(self.cells("contrast26", policy, "goal_task", "change_applied"), (40, 64, 64))
            self.assertEqual(self.cells("contrast26", policy, "regular_task", "change_applied"), (8, 16, 16))
            self.assertEqual(self.cells("contrast26", policy, "goal_task", "configuration_kept"), (96, 96, 96))
            self.assertEqual(self.cells("contrast26", policy, "regular_task", "configuration_kept"), (144, 144, 144))
        self.assertEqual(self.cells("reservation", "phase", "goal_task", "change_applied"), (20, 32, 32))
        self.assertEqual(self.cells("reservation", "phase", "regular_task", "change_applied"), (4, 8, 8))
        self.assertEqual(self.cells("reservation", "phase", "goal_task", "configuration_kept"), (48, 48, 48))
        self.assertEqual(self.cells("reservation", "phase", "regular_task", "configuration_kept"), (72, 72, 72))
        for policy in ("linked", "direct", "reactive"):
            self.assertEqual(self.cells("reservation", policy, "goal_task", "change_applied"), (20, 30, 30))
            self.assertEqual(self.cells("reservation", policy, "regular_task", "change_applied"), (0, 10, 10))
            self.assertEqual(self.cells("reservation", policy, "regular_task", "configuration_kept"), (70, 70, 70))
        for name in ("contrast26", "reservation"):
            for policy in self.series[name]["policies"].values():
                for cell in policy["groups"].values():
                    self.assertEqual(sum(cell["under_policy"].values()), cell["blocks"])
                    self.assertEqual(sum(cell["in_control"].values()), cell["blocks"])
                    self.assertEqual(sum(cell["pairs"].values()), cell["blocks"])
                    if not policy["is_control"]:
                        self.assertEqual(cell["control_in_another_session"], cell["blocks"])

    def test_key_numbers_of_the_timing(self):
        timing = self.result["timing"]
        loop = timing["closed_loop"]["series"]
        self.assertEqual({name: (loop[name]["classes"]["change_applied"]["tasks"],
                                 loop[name]["classes"]["configuration_kept"]["tasks"]) for name in loop},
                         {"pilot1": (83, 77), "pilot2": (46, 114), "reservation": (160, 640),
                          "contrast26": (160, 800)})
        applied = loop["contrast26"]["classes"]["change_applied"]["intervals"]
        self.assertEqual(applied["service_state_query_round_trip"],
                         {"n": 160, "min": 1013800, "median_low": 1395600, "median_high": 1396100,
                          "median_x2": 2791700, "max": 45745800, "negative": 0})
        self.assertEqual((applied["apply_round_trip"]["min"], applied["apply_round_trip"]["median_x2"],
                          applied["apply_round_trip"]["max"]), (2130700, 5260500, 45188100))
        self.assertEqual(loop["contrast26"]["order_on_the_coordinator_clock_holds"], {"tasks": 960, "of": 960})
        lab = timing["article4"]
        self.assertEqual((lab["all_series"]["windows"], lab["all_series"]["windows_with_a_change"]), (1532, 864))
        self.assertEqual(lab["all_series"]["stamps_present"]["decision_start_ns"], {"present": 1412, "of": 1532})
        self.assertEqual(lab["all_series"]["duration_field_equals_the_difference_of_stamps"],
                         {"equal": 1412, "of": 1412})
        self.assertEqual(lab["all_series"]["service_clock_named_time_monotonic_ns"], {"windows": 1532, "of": 1532})
        check = lab["series_with_decision_start_stamp"]["decision_interval_by_kind"][
            "selector_with_forecast_bounds"]["decision_start_to_decision_end"]
        self.assertEqual((check["n"], check["min"], check["median_x2"], check["max"]), (456, 132770, 569556, 3449229))
        execution = lab["series"]["r07"]["classes"]["change_without_injected_delay"]["intervals"][
            "mutation_start_to_mutation_end"]
        self.assertEqual((execution["n"], execution["min"], execution["max"]), (166, 492398, 100762502))
        for name, block in lab["series"].items():        # the two actions do not overlap in any series
            by_action = block["execution_by_action_without_injected_delay"]
            self.assertEqual(set(by_action), {"aE", "aS"}, name)
            self.assertLess(by_action["aE"]["max"], by_action["aS"]["min"], name)
            self.assertEqual(by_action["aE"]["n"] + by_action["aS"]["n"],
                             block["classes"]["change_without_injected_delay"]["windows"], name)
        self.assertEqual(len(lab["series"]), 8)
        slow = lab["series"]["r04"]["execution_by_action_without_injected_delay"]["aS"]
        self.assertEqual((slow["n"], slow["min"], slow["median_low"], slow["max"]), (25, 69390763, 95208600, 415244202))
        five = timing["article5_series1"]["groups"]
        self.assertEqual({name: group["episodes"] for name, group in five.items()},
                         {"atomic_revalidation/applied": 24, "atomic_revalidation/rejected": 48,
                          "precheck_control/applied": 72})
        pointer = five["atomic_revalidation/applied"]["intervals"]["mutation_started_to_applied"]
        self.assertEqual((pointer["n"], pointer["min"], pointer["median_x2"], pointer["max"]), (24, 1683, 3906, 2674))
        rejected = five["atomic_revalidation/rejected"]["intervals"]
        self.assertEqual(rejected["validated_to_rejection_recorded"]["n"], 48)
        self.assertEqual(rejected["mutation_started_to_applied"], {"n": 0})

    def test_every_summary_side_is_a_recorded_interval_or_a_named_absence(self):
        rows = [row for row in self.result["timing"]["summary"] if row.get("available")]
        self.assertEqual(len(rows), 20)
        for row in rows:
            for key in ("check_time", "execution_time"):
                side = row[key]
                if side["recorded"]:
                    self.assertIsNone(side["absent_because"])
                else:
                    self.assertTrue(side["absent_because"] or side["missing_stamp"], row["group"])
                for entry in side["recorded"]:
                    self.assertGreater(entry["stat"]["n"], 0)
                    self.assertTrue(entry["clock"])
                    self.assertEqual({type(entry["stat"][name]) for name in ("min", "median_low", "max")}, {int})
        by_group = {row["group"]: row for row in rows if "class" not in row}
        self.assertEqual(by_group["article5/series1 atomic_revalidation, rejected"]["execution_time"]["absent_because"],
                         "rejected_before_execution")
        self.assertEqual(by_group["article5/series1 precheck_control, applied"]["check_time"]["absent_because"],
                         "no_final_check_in_this_order")
        self.assertEqual(by_group["article4/r01"]["check_time"]["missing_stamp"], "decision_start_ns")
        self.assertEqual(by_group["article4/r04"]["check_time"]["absent_because"], "no_window_with_a_forecast_check")

    def test_every_gap_row_has_its_fields(self):
        rows = self.result["gaps"]
        self.assertEqual(len(rows), 15)
        for row in rows:
            self.assertEqual(set(row), {"field", "group", "status", "where", "missing", "limit", "units"})
            self.assertTrue(row["units"] and all(type(value) is int for value in row["units"].values()))
            # status follows from what is recorded, what is missing and what the record cannot show
            expected = {(False, True, False): "gap", (True, True, False): "partly",
                        (True, False, True): "observed_with_a_limit", (True, False, False): "observed"}
            self.assertEqual(row["status"],
                             expected[bool(row["where"]), bool(row["missing"]), bool(row["limit"])], row["field"])
        self.assertEqual([sum(row["status"] == name for row in rows)
                          for name in ("observed", "observed_with_a_limit", "partly", "gap")], [1, 4, 6, 4])
        self.assertEqual({(row["field"], row["group"]) for row in rows if row["status"] == "gap"},
                         {("outcome of the goal task under execution", "article 4 (r01-r08)"),
                          ("outcome of the goal task under execution", "article 5, series 1"),
                          ("the same outcomes in the paired control", "article 4 (r01-r08)"),
                          ("the same outcomes in the paired control", "article 5, series 1")})

    def test_no_outcome_is_filled_in_where_it_was_not_observed(self):
        looks_filled = re.compile(r"goal_task|regular_task|under_policy|in_control|reached|prevented|outcome",
                                  re.IGNORECASE)
        for name in ("article4", "article5_series1"):
            found = [path for path, key, _ in walk(self.result["timing"][name]) if looks_filled.search(key)]
            self.assertEqual(found, [], name)
        found = [path for path, key, _ in walk(self.result["article5_series1_requests"]) if looks_filled.search(key)]
        self.assertEqual(found, [])
        self.assertEqual(self.result["article5_series1_requests"]["episodes_with_a_key_about_a_goal_or_a_receiver"],
                         {"episodes": 0, "of": 144})
        self.assertEqual(set(self.series), {"pilot1", "pilot2", "reservation", "contrast26"})
        self.assertEqual(self.result["new_measurements"], 0)

    def test_agreement_with_the_stored_results_of_articles_3_and_5(self):
        agreement = self.result["agreement"]
        self.assertEqual({name: (block["cells_compared"], block["equal"], block["different"])
                          for name, block in agreement.items()},
                         {"article3_paired_json": (504, 504, []), "traceability_json_divergence": (1152, 1152, []),
                          "traceability_md_section_9a": (48, 48, [])})

    def test_no_machine_path_and_no_excluded_word(self):
        path = re.compile(r"[A-Za-z]:[\\/]|\\\\|/home/|/Users/|/mnt/|claude-checks|wt-claude|wt-article")
        words = re.compile(r"оракул|плеч|семь[яиюе]|зерн|вето|контраст|компаратор", re.IGNORECASE)
        texts = {"timing_outcomes.json": M.STORED.read_text(encoding="utf-8")}
        if M.DOCUMENT.is_file():
            texts["TIMING_OUTCOMES.md"] = M.DOCUMENT.read_text(encoding="utf-8")
        texts["timing_outcomes.py"] = Path(M.__file__).read_text(encoding="utf-8")
        for name, text in texts.items():
            self.assertEqual(path.findall(text), [], name)
            if name != "timing_outcomes.py":
                self.assertEqual(words.findall(text), [], name)

    def test_the_tables_of_the_document_are_the_rows_of_the_program(self):
        if not M.DOCUMENT.is_file():
            self.skipTest("TIMING_OUTCOMES.md is absent, nothing compared")
        text = M.DOCUMENT.read_text(encoding="utf-8")
        expected = [row for rows in M.document_rows(self.result).values() for row in rows]
        self.assertEqual(M.document_tables(text), expected)
        self.assertLessEqual(len(text.splitlines()), 130)
        self.assertIn("расчёт с эталонной ролью, контроллеру недоступно", text)
        self.assertIn("пересчёт старых журналов", text)
        # numbers written in the prose of the document, recounted from the stored result
        plain = text.replace("\u00a0", " ")
        relayed = [block["receiver_rows"] for block in self.series.values()]
        rows = sum(block["receiver_rows"] for block in relayed)
        self.assertEqual(rows, sum(block["equal_to_the_relayed_service_reply"] for block in relayed))
        self.assertIn(f"{rows:,} из {rows:,} строк".replace(",", " "), plain)
        cells = [cell for block in self.series.values() for policy in block["policies"].values()
                 if not policy["is_control"] for cell in policy["groups"].values()]
        pairs = sum(cell["blocks"] for cell in cells)
        self.assertEqual(pairs, sum(cell["control_in_another_session"] for cell in cells))
        self.assertEqual(0, sum(cell["pairs"]["with_unknown_or_missing"] for cell in cells))
        self.assertIn(f"{pairs:,} из {pairs:,} пар".replace(",", " "), plain)
        self.assertIn(f"0 из {pairs:,} пар".replace(",", " "), plain)
        two = [name for name, block in self.result["timing"]["article4"]["intervals"].items()
               if block["read_by"].startswith("two processes")]
        self.assertEqual(len(two), 5)
        self.assertIn("пять вспомогательных интервалов", plain)


class Recount(unittest.TestCase):
    """Reads the archives read-only; a series that is not found is a skip, not a pass."""

    def test_a_new_recount_equals_the_stored_result(self):
        saved = stored()
        result = M.build()
        timing = result["timing"]
        missing = [name for name, block in timing["closed_loop"]["series"].items() if not block.get("available")]
        missing += [name for name in ("article4", "article5_series1") if not timing[name].get("available")]
        if missing:
            self.skipTest("series not available here, nothing compared: " + ", ".join(missing))
        self.assertEqual(json.loads(json.dumps(result, ensure_ascii=False)), saved)


if __name__ == "__main__":
    unittest.main()
