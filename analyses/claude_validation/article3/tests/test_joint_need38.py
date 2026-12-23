"""Tests for joint/need38_check.py (message 08 of Codex, binding37/direct/NEED.md).

Run from analyses/claude_validation/article3:

    python -X utf8 -B -m unittest tests.test_joint_need38 -v

The classes Rules, Verifier, RuleT and Program use synthetic rows and need no archive.
The class Archive reruns the whole program (it starts the tests and check_need.py of Codex
in separate interpreters) and compares the result with joint/need38_check.json; it is
skipped with a message when CV_MAIN_ROOT (or this branch) has no
binding37/direct/check_need.py.  A skip is not a pass.
"""
import contextlib
import copy
import io
import json
from pathlib import Path
import re
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import need38_check as N  # noqa: E402

P = N.P
AGE = N.AGE_NS
SERIES = N.series_dir()
# Synthetic single-phase table of the shape of PI_phase with the history "both".
SINGLE = {"q0": "a0", "q1": "aS", "q2": "aS", "q3": "aS", "q4": "a0", "q5": "aE"}
KEEP_ALL = {q: "a0" for q in P.PHASES}


def row(task, version, op, code, truth, age, mode="clean"):
    return dict(key=["s%d" % task, "c", "t%d" % task, "x%d-%d" % (task, version), str(version)],
                session=task, version=version, task=1, mode=mode, op=op, truth=truth, code=code, age=age)


def steps(rows, single, confirm, action):
    return dict(zip(N.STEP_ORDER, N.rule_t_cell(rows, single, confirm, action)["steps"]))


class Rules(unittest.TestCase):
    def test_request_on_the_four_codes_for_every_kind_of_work(self):
        for op in (1, 2, 3, 4, 5):
            other = "q%d" % op
            for code in N.REQUEST_CODES:
                self.assertEqual(N.selection(op, code), (True, ("q0", other)))
            self.assertEqual(N.selection(op, "0011"), (False, (other,)))
            self.assertEqual(N.selection(op, "1100"), (False, ("q0",)))
            self.assertEqual(N.selection(op, "111?"), (False, (other,)))
            self.assertEqual(N.selection(op, "0?00"), (False, ("q0",)))
            for code in ("??01", "?011", "001?", "0?01", "????"):
                self.assertTrue(N.selection(op, code)[0], code)

    def test_conflict_rule_does_not_ask_when_four_agree(self):
        self.assertEqual(N.selection(3, "0000", "conflict"), (False, ("q0",)))
        self.assertEqual(N.selection(3, "1111", "conflict"), (False, ("q3",)))
        self.assertEqual(N.selection(3, "0001", "conflict"), (True, ("q0", "q3")))
        self.assertEqual(N.selection(3, "0010", "all"), (True, ("q0", "q3")))

    def test_invalid_inputs(self):
        for op, code, rule in ((0, "0000", "selective"), (3, "000", "selective"), (3, "00x0", "selective"),
                               (3, "0000", "other"), ("q3", "0000", "selective")):
            with self.assertRaises(ValueError):
                N.selection(op, code, rule)

    def test_late_answer_keeps_every_role_and_is_not_requested(self):
        self.assertEqual(N.phase_set(row(1, 1, 3, "0000", "q0", AGE)), (False, list(P.PHASES), False))
        self.assertEqual(N.phase_set(row(1, 1, 3, "0000", "q0", AGE - 1)), (True, ["q0", "q3"], True))

    def test_common_error_is_agreement_on_the_other_role(self):
        self.assertTrue(N.is_common_error(row(1, 1, 3, "0000", "q3", 5)))
        self.assertTrue(N.is_common_error(row(1, 1, 3, "1111", "q0", 5)))
        self.assertFalse(N.is_common_error(row(1, 1, 3, "0000", "q0", 5)))
        self.assertFalse(N.is_common_error(row(1, 1, 3, "0001", "q3", 5)))
        self.assertFalse(N.is_common_error(row(1, 1, 3, "0000", "q3", AGE)))

    def test_grid_and_orders_are_the_declared_ones(self):
        self.assertEqual(N.CONFIRM_BOUNDS_NS, (None, 0, 1_000_000, 5_000_000, 20_000_000, 50_000_000,
                                               100_000_000, 200_000_000))
        self.assertEqual(N.ACTION_BOUNDS_NS, (0, 500_000, 20_000_000))
        self.assertEqual(AGE, 250_000_000)
        self.assertEqual(N.CLASS_ORDER, ("same", "extra", "missed", "different"))


class Verifier(unittest.TestCase):
    def rows(self, age=10):
        """Five tasks: a transition q1 -> q3 answered through requests, the rest regular."""
        out = [row(1, 1, 1, "0000", "q1", age, "shared_grant"), row(1, 2, 3, "1110", "q3", age + 5, "shared_grant")]
        for task in (2, 3, 4, 5):
            out += [row(task, 1, 2, "1100", "q0", 7), row(task, 2, 2, "0011", "q2", 7)]
        return out

    def test_counts_without_and_with_a_source(self):
        rows = self.rows()
        none = N.evaluate(rows, N.phase_set)
        self.assertEqual(none["total"], [8, 0, 2])
        self.assertEqual(none["pairs"], [0, 1])
        self.assertFalse(none["feasible"])
        zero = N.evaluate(rows, N.phase_set, 0)
        self.assertEqual((zero["total"], zero["pairs"], zero["failed"], zero["feasible"]), ([10, 0, 0], [1, 1], [], True))

    def test_deadline_is_strict_and_the_limit_is_found_to_the_nanosecond(self):
        rows = self.rows(age=100)
        limit = N.max_delay(rows, N.phase_set)
        self.assertEqual(limit, AGE - 105 - 1)
        self.assertTrue(N.evaluate(rows, N.phase_set, limit)["feasible"])
        after = N.evaluate(rows, N.phase_set, limit + 1)
        self.assertFalse(after["feasible"])
        self.assertEqual(after["failed_counts"]["shared_grant/q3"], [0, 1])

    def test_conflict_rule_excludes_the_reference_role_under_a_common_error(self):
        rows = self.rows()
        result = N.evaluate(rows, lambda r: N.phase_set(r, "conflict"), 0)
        self.assertEqual(result["total"], [9, 1, 0])           # q1 answered as q0 by four agreeing sources
        self.assertIn("shared_grant/q1", result["failed"])
        self.assertIsNone(N.max_delay(rows, lambda r: N.phase_set(r, "conflict")))

    def test_bad_delay_and_incomplete_task(self):
        rows = self.rows()
        for delay in (-1, True, 0.5):
            with self.assertRaises(N.base.CheckFailed):
                N.evaluate(rows, N.phase_set, delay)
        with self.assertRaises(N.base.CheckFailed):
            N.evaluate(rows[:-1], N.phase_set, 0)

    def test_groups_and_replacements(self):
        rows = self.rows()
        table = N.groups(rows)
        self.assertEqual(table["q1/0000"]["by_condition_and_reference"], {"shared_grant/q1": 1})
        self.assertTrue(table["q1/0000"]["request"])
        self.assertFalse(table["q2/1100"]["request"])
        violating, total = N.replacements(rows, table)
        self.assertEqual(total, 6)                              # two requested groups, three answers each
        self.assertEqual(violating, 4)                          # any answer other than the reference role fails


class RuleT(unittest.TestCase):
    def rows(self):
        return [
            row(1, 1, 3, "0011", "q3", 10),            # single q3: act
            row(1, 2, 3, "1100", "q0", 10),            # single q0: keep
            row(2, 1, 4, "0000", "q4", 10),            # {q0,q4}: both a0, no request
            row(2, 2, 3, "0000", "q3", 10),            # {q0,q3}: the action depends on the answer
            row(3, 1, 5, "1111", "q0", AGE - 1000),    # {q0,q5}: depends, 1000 ns left
            row(3, 2, 5, "0011", "q5", AGE - 1000),    # single q5: act if the action fits in 1000 ns
            row(4, 1, 1, "0001", "q1", AGE),           # late
            row(4, 2, 1, "0011", "q1", AGE + 5),       # late
        ]

    def test_every_step_class(self):
        rows = self.rows()
        self.assertEqual(steps(rows, SINGLE, None, 0), dict(
            act_without_request=2, keep_single_phase=1, keep_same_action_for_every_phase=1,
            keep_late_or_full_set=2, keep_no_confirmation_source=2, keep_invalid_answer=0,
            request_made=0, kept_no_time_to_confirm=0, kept_no_time_to_act=0))
        with_source = steps(rows, SINGLE, 0, 0)
        self.assertEqual((with_source["request_made"], with_source["keep_no_confirmation_source"]), (2, 0))
        tight = steps(rows, SINGLE, 600, 400)                   # 600 + 400 is not less than 1000
        self.assertEqual((tight["request_made"], tight["kept_no_time_to_confirm"], tight["act_without_request"]), (1, 1, 2))
        slow = steps(rows, SINGLE, 0, 1000)
        self.assertEqual((slow["request_made"], slow["kept_no_time_to_confirm"], slow["kept_no_time_to_act"],
                          slow["act_without_request"]), (1, 1, 1, 1))
        for confirm in N.CONFIRM_BOUNDS_NS:
            for action in N.ACTION_BOUNDS_NS:
                self.assertEqual(sum(N.rule_t_cell(rows, SINGLE, confirm, action)["steps"]), len(rows))

    def test_requests_only_where_the_action_depends_on_the_answer(self):
        rows = self.rows()
        d = N.dependence(rows, SINGLE)
        self.assertEqual((d["selection_requests"], d["two_roles_action_depends"], d["two_roles_same_action"],
                          d["single_answer"], d["late"]), (3, 2, 1, 3, 2))
        self.assertEqual(d["action_depends_by_kind_of_work"], {"1": 0, "2": 0, "3": 1, "4": 0, "5": 1})
        self.assertEqual(N.dependence(rows, KEEP_ALL)["two_roles_action_depends"], 0)
        self.assertEqual(steps(rows, KEEP_ALL, 0, 0)["request_made"], 0)

    def test_ideal_source_gives_the_reference_proposal_when_there_is_time(self):
        rows = self.rows()
        cell = N.classify_rows(rows, SINGLE, lambda r: N.with_ideal_source(r, SINGLE, 0, 0))
        self.assertEqual(cell["all"], [6, 0, 2, 0])             # only the two late operations are missed
        self.assertEqual(cell["late_within_all"], [0, 0, 2, 0])
        self.assertEqual(cell["common_error"], [3, 0, 0, 0])
        self.assertEqual(cell["not_same_by_cause"], {"missed|keep_late_or_full_set": 2})
        tight = N.classify_rows(rows, SINGLE, lambda r: N.with_ideal_source(r, SINGLE, 0, 1000))
        self.assertEqual(tight["all"], [5, 0, 3, 0])            # q5 single cannot act; {q0,q5} kept is the same as q0
        self.assertEqual(tight["not_same_by_cause"],
                         {"missed|keep_late_or_full_set": 2, "missed|kept_no_time_to_act": 1})

    def test_without_a_source_and_with_the_conflict_rule(self):
        rows = self.rows()
        base = N.baselines(rows, SINGLE)
        self.assertEqual(base["rule_d_on_selection_set_no_source"]["all"], [5, 0, 3, 0])
        self.assertEqual(base["variant_b_on_selection_set_no_source"]["all"], [5, 1, 2, 0])
        conflict = base["conflict_only_selection_ideal_source_zero_bounds"]
        self.assertEqual(conflict["common_error"], [1, 1, 1, 0])     # q3 answered q0: missed; q0 answered q5: extra
        self.assertNotIn("rule_d_on_recorded_answer_direct", base)   # synthetic rows carry no recorded answers

    def test_rows_are_not_changed_by_the_calculation(self):
        rows = self.rows()
        before = copy.deepcopy(rows)
        N.rule_t_cell(rows, SINGLE, 1_000_000, 500_000)
        N.reference_grid(rows, SINGLE)
        N.evaluate(rows, N.phase_set, 5)
        self.assertEqual(rows, before)                          # computed moments never enter the records


class Program(unittest.TestCase):
    def test_comparison_reports_a_disagreement(self):
        codex = {node: {"requests_selective": value} for node, value in zip(N.NODES, (2400, 2388))}
        mine = {node: {"requests_selective": value} for node, value in zip(N.NODES, (2400, 2387))}
        lines = N.comparison(["requests_selective"], codex, mine)
        self.assertEqual([c["reproduced"] for c in lines], [True, False])

    def test_exit_codes(self):
        saved = N.series_dir, N.compute
        try:
            with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                N.series_dir = lambda: None
                self.assertEqual(N.main([]), 2)
                N.series_dir = lambda: Path(".")
                N.compute = lambda: dict(all_checks_hold=False)
                self.assertEqual(N.main([]), 1)
                N.compute = lambda: dict(all_checks_hold=True)
                self.assertEqual(N.main([]), 0)
        finally:
            N.series_dir, N.compute = saved

    def test_numbers_of_codex_are_read_from_his_output(self):
        blank = dict(calls=0, total=[0, 0, 0], changes=[0, 0], min_slack_ns=1, passed=0, fail=[], failed_counts={})
        rules = dict(
            selective=dict(absent=dict(blank, calls=3, total=[5, 0, 3], changes=[1, 2], min_slack_ns=11),
                           at_limit=dict(blank, total=[7, 0, 1], changes=[2, 2]), max_delay_ns=9,
                           next_ns=dict(blank, failed_counts={"m/q1": {"correct": 0, "unresolved": 1}})),
            conflict=dict(absent=dict(blank, calls=2), ideal_zero=dict(blank, total=[7, 1, 0])),
            all=dict(absent=dict(blank, calls=7), at_limit=dict(blank, changes=[2, 2]), max_delay_ns=8,
                     next_ns=dict(blank, changes=[1, 2], passed=4)))
        line = ("observed " + json.dumps(dict(forced={"q1/0000": {}}, rules=rules))).encode()
        n = N.codex_numbers(line)["observed"]
        self.assertEqual((n["operations"], n["already_late"], n["requests_selective"]), (8, 1, 3))
        self.assertEqual(n["max_equal_delay_without_new_lateness_ns"], 10)
        self.assertEqual(n["conflict_only_ideal_source_excluded"], [1, 8])
        self.assertEqual(n["selective_limiting_cell_at_limit_and_after"], [None, [0, 1]])

    def test_document_is_short_and_avoids_the_excluded_words(self):
        text = (N.HERE / "NEED38.md").read_text(encoding="utf-8")
        self.assertLessEqual(len(text.splitlines()), 120)
        for pattern in (r"оракул\w*", r"плеч\w*", r"семь(я|и|ю|е|ёй|ей)", r"семей", r"зерн\w*", r"вето",
                        r"контраст\w*", r"компаратор\w*"):
            self.assertIsNone(re.search(r"\b" + pattern + r"\b", text.lower()), pattern)


@unittest.skipIf(SERIES is None, "binding37/direct/check_need.py not found: set CV_MAIN_ROOT or update the branch")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = json.loads(N.base.dump(N.compute()))
        cls.stored = json.loads(N.OUTPUT.read_text(encoding="utf-8"))
        cls.block = cls.result["reference_role_block"]

    def test_equal_to_stored_json(self):
        self.assertEqual(self.result, self.stored)

    def test_every_check_holds(self):
        self.assertTrue(self.result["all_checks_hold"], self.result["checks"])
        self.assertEqual(len(self.result["checks"]), 12)
        self.assertEqual(self.result["codex_run"]["unittest"]["tests_run"], 25)
        self.assertEqual(self.result["selection_vs_codex_route"], dict(inputs=1215, equal=1215))
        for node in N.NODES:
            self.assertEqual(self.result["agreement_with_codex_rows"][node], dict(operations=5600, equal=5600))

    def test_numbers_of_message_08(self):
        lines = self.result["comparison_controller_side"] + self.block["comparison"]
        self.assertEqual(len(lines), 39)
        self.assertTrue(all(c["reproduced"] for c in lines))
        value = {(c["claim"], c["node"]): c["my_value"] for c in lines}
        for claim, internal, mtd in (
                ("conflict_only_ideal_source_excluded", [400, 5600], [398, 5600]),
                ("requests_selective", 2400, 2388), ("already_late", 0, 40),
                ("selective_no_source_correct_excluded_unresolved", [3200, 0, 2400], [3172, 0, 2428]),
                ("selective_no_source_pairs", [320, 560], [311, 560]),
                ("max_equal_delay_without_new_lateness_ns", 204_500_886, 1_105_265),
                ("selective_max_delay_for_thresholds_ns", 233_688_835, 230_742_830),
                ("all_timely_max_delay_ns", 233_304_296, 230_563_324)):
            self.assertEqual((value[claim, "INTERNAL"], value[claim, "MTD-CONTROLLER"]), (internal, mtd), claim)

    def test_requests_of_rule_t(self):
        expected = {"observed": {"PI_phase|both": (1920, 480), "Pstate|both": (2400, 0), "PI_phase|none": (0, 2400)},
                    "observed_mtd": {"PI_phase|both": (1910, 478), "Pstate|both": (2388, 0), "PI_phase|none": (0, 2388)}}
        order = list(N.STEP_ORDER)
        for node, by_policy in expected.items():
            for name, (depends, same) in by_policy.items():
                entry = self.result["rule_t"][node][name]
                possible = entry["requests_possible"]
                self.assertEqual((possible["two_roles_action_depends"], possible["two_roles_same_action"]), (depends, same))
                self.assertEqual(len(entry["cells"]), 24)
                for cell in entry["cells"]:
                    s = dict(zip(order, cell["steps"]))
                    self.assertEqual(sum(cell["steps"]), 5600)
                    asked = s["request_made"] + s["kept_no_time_to_confirm"] + s["keep_no_confirmation_source"]
                    self.assertEqual(asked, depends)
                    self.assertEqual(s["keep_late_or_full_set"], possible["late"])
                    if cell["confirm_bound_ns"] is None:
                        self.assertEqual(s["request_made"], 0)

    def test_reference_block_is_separate_and_ideal_source_adds_no_change(self):
        self.assertEqual(self.block["note"], "расчёт с эталонной ролью, контроллеру недоступно")
        outside = json.dumps({k: v for k, v in self.result.items()
                              if k not in ("reference_role_block", "strata", "evidence_kinds", "field_names", "gaps")})
        for name in ("truth", "reference", "common_error", "condition", "shared_grant", "selective_", "mixed"):
            self.assertNotIn('"' + name, outside)
        self.assertEqual(set(self.result["codex_run"]["numbers_controller_side"]["observed"]),
                         set(N.CONTROLLER_SIDE) | {"requests_conflict_only"})
        for node, common in (("observed", 400), ("observed_mtd", 398)):
            recount = self.block["recount"][node]
            self.assertEqual(recount["common_error_operations"], common)
            self.assertEqual(recount["common_error_by_condition"], {"shared_grant": common})
            for name, cells in self.block["classification"][node].items():
                for cell in cells:
                    self.assertEqual(sum(cell["all"]), 5600)
                    self.assertEqual(sum(cell["common_error"]), common)
                    self.assertEqual(sum(cell["reference_regular"]), 2800)
                    self.assertEqual((cell["all"][1], cell["all"][3]), (0, 0))        # no extra, no different
                    self.assertEqual(cell["reference_regular"][0], 2800)
                    self.assertFalse(any("confirmation_late" in k or "outside" in k for k in cell["not_same_by_cause"]))
                    if cell["confirm_bound_ns"] == 0 and cell["action_bound_ns"] == 0:
                        self.assertEqual(cell["all"][2], cell["late_within_all"][2])  # only late ones are missed

    def test_baselines_and_previous_check(self):
        previous = json.loads(N.B.OUTPUT.read_text(encoding="utf-8"))["tallies"]
        for node in N.NODES:
            for policy in ("PI_phase", "Pstate"):
                base = self.block["baselines"][node][policy + "|both"]
                for variant in ("direct", "cross", "majority", "joint", "open"):
                    mine = base["rule_d_on_recorded_answer_" + variant]
                    late = mine["late_within_all"]
                    same, extra, missed, different, n_late = previous[node]["rule_d|%s|both|%s" % (policy, variant)]
                    self.assertEqual([a - b for a, b in zip(mine["all"], late)], [same, extra, missed, different])
                    self.assertEqual(sum(late), n_late)
                self.assertEqual(base["rule_d_on_selection_set_no_source"]["all"][1], 0)
                variant_b = base["variant_b_on_selection_set_no_source"]
                self.assertEqual(variant_b["all"][2], variant_b["late_within_all"][2])   # B misses only late ones
        for node, policy, extra_and_missed in (("observed", "PI_phase", (160, 160)), ("observed_mtd", "PI_phase", (159, 159)),
                                               ("observed", "Pstate", (200, 200)), ("observed_mtd", "Pstate", (199, 199))):
            conflict = self.block["baselines"][node][policy + "|both"]["conflict_only_selection_ideal_source_zero_bounds"]
            self.assertEqual(tuple(conflict["common_error"][1:3]), extra_and_missed)

    def test_pairs_of_message_07_under_rule_t(self):
        sessions = self.result["pairs_message_07"]["sessions"]
        self.assertEqual([s["session"] for s in sessions], [509, 260, 747, 467])
        self.assertEqual([s["age_ns"] for s in sessions], [14141160, 13818562, 16459307, 15923408])
        references = self.block["pairs_message_07"]["sessions"]
        for side, ref, final in zip(sessions, references, ("a0", "aS", "a0", "aE")):
            self.assertEqual(side["four_source_code"], "0000")
            self.assertNotIn("reference", side)
            cells = [c for c in side["cells"] if c["policy_history"] == "PI_phase|both"]
            self.assertEqual([c["confirm_bound_ns"] for c in cells], [1_000_000, 200_000_000])
            for c in cells:
                self.assertEqual((c["step"], c["action_until_confirmation"]), ("request_confirmation", "a0"))
                self.assertEqual(c["computed_latest_confirmation_ns"], side["age_ns"] + c["confirm_bound_ns"])
                self.assertGreater(c["computed_margin_to_deadline_ns"], 0)
            for c in ref["cells"]:
                if c["policy_history"] == "PI_phase|both":
                    self.assertEqual((c["proposal_after_ideal_confirmation"], c["relation"]), (final, "same"))
            for c in side["cells"]:
                if c["policy_history"] == "PI_phase|none":
                    self.assertEqual((c["step"], c["reason"]), ("keep", "same_action_for_every_phase"))

    def test_gaps_and_no_machine_paths(self):
        for node in N.NODES:
            self.assertEqual(len(self.result["gaps"][node]), 5)
            for gap in self.result["gaps"][node]:
                self.assertEqual((gap["fields_found"], gap["field_names_searched"]), (0, 113))
        text = N.OUTPUT.read_text(encoding="utf-8") + (N.HERE / "need38_check.py").read_text(encoding="utf-8")
        self.assertIsNone(re.search(r"[A-Za-z]:[\\/]|claude-checks|Users", text))


if __name__ == "__main__":
    unittest.main()
