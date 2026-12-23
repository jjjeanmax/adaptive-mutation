"""traceability.py: rules on synthetic input, then the stored result against a new recount.

Run from analyses/claude_validation/common:

    python -B -m unittest tests.test_traceability -v

The recount reads the archives of four articles read-only.  Series that are not found
(CV_MAIN_ROOT, ARTICLE4_LAB or ARTICLE4_BRANCH_ROOT, ARTICLE5_BRANCH_ROOT or the sibling work trees) are skipped with a
message; a skip is not a pass.  Evidence kind of every number checked here: recount of old logs;
the blocks ``phase_sets`` are a computed model on a recount of old logs.
"""
import hashlib
import json
import re
import sys
import unittest
from collections import Counter
from pathlib import Path

sys.dont_write_bytecode = True
ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from common import phase_set_policy as P  # noqa: E402
from common import traceability as T      # noqa: E402


def flags(**levels):
    row = T.empty_flags()
    for level, value in levels.items():
        for name in row[level]:
            row[level][name] = value
    return row


class Rules(unittest.TestCase):
    """No archive needed."""

    def test_every_level_has_conditions_and_all_start_false(self):
        self.assertEqual(list(T.LEVELS), ["L1", "L2", "L3", "L4", "L5", "L6", "L7"])
        row = T.empty_flags()
        self.assertTrue(all(row[level] and not any(row[level].values()) for level in T.LEVELS))

    def test_tasks_without_records_stay_in_the_denominator(self):
        out = T.summarise([flags(L2=True), flags()], assigned=5)
        self.assertEqual((out["assigned_tasks"], out["tasks_with_records"]), (5, 2))
        self.assertEqual((out["levels"]["L2"]["reached"], out["levels"]["L2"]["of"]), (1, 5))
        self.assertEqual(out["fully_traceable"], {"tasks": 0, "of": 5})
        with self.assertRaises(ValueError):
            T.summarise([flags(), flags()], assigned=1)

    def test_a_level_needs_every_condition(self):
        row = flags(L3=True)
        row["L3"]["own_identifier_or_version"] = False
        out = T.summarise([row], assigned=1)
        self.assertEqual(out["levels"]["L3"]["reached"], 0)
        self.assertEqual(out["levels"]["L3"]["conditions"]["inputs_named"], 1)

    def test_chain_stops_at_the_first_missing_level(self):
        full = flags(**{level: True for level in T.LEVELS})
        out = T.summarise([full, flags(L2=True, L3=True, L5=True)], assigned=2)
        self.assertEqual(out["fully_traceable"], {"tasks": 1, "of": 2})
        self.assertEqual(out["chain"]["from_L2"]["tasks_reaching"],
                         {"L2": 2, "L3": 2, "L4": 1, "L5": 1, "L6": 1, "L7": 1})
        self.assertEqual(T.summarise([flags(L2=True)], 1)["chain"]["from_L1"]["ends_after"], None)
        self.assertEqual(T.summarise([flags(L2=True)], 1)["chain"]["from_L2"]["ends_after"], "L2")

    def test_own_rule_keeps_the_configuration_when_the_regular_role_is_admissible(self):
        def never(*args):
            raise AssertionError("choice.pick must not be needed here")
        task = {"answer": {"valid": True, "dependency": "e"}, "facts": "both", "seed": 1}
        self.assertEqual(T.own_rule("reservation", "linked", task, ["q0", "q3"], never), "a0")
        self.assertEqual(T.own_rule("reservation", "linked", task, ["q3"], never), "aE")
        self.assertEqual(T.own_rule("reservation", "phase", task, ["q0"], never), "a0")
        self.assertEqual(T.own_requests("reservation", "phase", task, ["q0", "q3"]), [])
        self.assertEqual(T.own_requests("reservation", "phase", task, ["q3"]), [("PI_phase", ["q3"], "both", 1)])
        invalid = dict(task, answer={"valid": False, "dependency": None})
        self.assertEqual(T.own_rule("contrast26", "phase", invalid, ["q3"], never), "a0")
        single = {"q0": "a0", "q3": "aE"}
        self.assertEqual(P.rule_d(["q0", "q3"], single)[0], "a0")
        self.assertEqual(P.rule_b(["q0", "q3"], single)[0], "aE")

    def test_direct_rule_transcription(self):
        def rows(grant, target, box, fields, history, secondary=None, distorted=None):
            def call(answer):
                return [(1, {"reply": {"answer": answer}})]
            return {"call:source:next": call({"grant": grant, "distorted": distorted}),
                    "call:service:prepare": call({"target": target, "history": history,
                                                  "service": {"request": {"fields": fields}, "secondary": secondary}}),
                    "call:recorder:reserve": call({"box": box})}
        history = [["use", "e", 200], ["advertise", "s", 200]]
        stored = [{}, {"stored_digest": "x"}]
        self.assertEqual(T.direct_observable(rows(None, "t", "t", ["items"], history)), "a0")       # no grant
        self.assertEqual(T.direct_observable(rows("t", "t", "t", ["items"], history)), "a0")        # match
        self.assertEqual(T.direct_observable(rows("g", "t", "t", ["channel"], history)), "a0")      # channel
        self.assertEqual(T.direct_observable(rows("g", "t", "t", ["items"], history)), "aS")        # advertised
        self.assertEqual(T.direct_observable(rows("g", "t", "t", ["content"], history, stored)), "aE")   # used
        self.assertEqual(T.direct_observable(rows("g", "t", "t", ["items"], history, distorted="d")), "a0")  # conflict

    def test_outcome_is_unknown_without_all_four_rows(self):
        def receipt(slot, complete):
            return (slot, {"answer": {"slot": slot, "complete": complete, "work_ok": True}})
        three = {"recorder:receipt": [receipt(n, False) for n in (1, 2, 3)]}
        self.assertEqual(T.outcome(three)["complete"], "unknown")
        four = {"recorder:receipt": [receipt(n, False) for n in (1, 2, 3, 4)]}
        self.assertEqual(T.outcome(four)["complete"], "no")
        self.assertEqual(T.outcome({"recorder:receipt": [receipt(1, True)]})["complete"], "yes")

    def test_article5_event_is_counted_only_between_choice_and_check(self):
        def episode(event_at, required_done):
            return {"prepared": {"ticket": {"prepared_ns": 10, "deadline_ns": 90}},
                    "receipt": {"validated_ns": 50, "applied_ns": None, "status": "rejected",
                                "changed_versions": ["task.required.open"]},
                    "intervening_event": {"started_ns": event_at, "completed_ns": event_at + 1},
                    "tasks": [{"key": "task.required.open", "finalized_ns": required_done},
                              {"key": "task.unrelated.open", "finalized_ns": 70}],
                    "legitimate_requests": [{"correct": True, "timely": True}, {"correct": False, "timely": True}]}
        group, facts = Counter(), Counter()
        T.article5_between(episode(20, 30), group, facts)
        T.article5_between(episode(60, 5), group, facts)
        self.assertEqual(group["episodes"], 2)
        self.assertEqual(group["event_between_choice_and_check"], 1)
        self.assertEqual(group["required_task_finished_between_choice_and_check"], 1)
        self.assertEqual(group["unrelated_task_finished_between_choice_and_check"], 0)
        self.assertEqual((group["rejected_before_execution"], group["change_applied"]), (2, 0))
        self.assertEqual((group["regular_requests"], group["regular_requests_not_correct"]), (4, 2))
        self.assertEqual(facts["decision_deadline_recorded"], 2)

    def test_no_module_of_codex_is_imported(self):
        loaded = {name.split(".")[0] for name in sys.modules}
        self.assertFalse(loaded & {"choice", "estimate", "hypotheses_v3", "workflow_phase_review", "admission"})


class Stored(unittest.TestCase):
    """The stored JSON against a new recount of the archives."""

    @classmethod
    def setUpClass(cls):
        if not T.STORED.is_file():
            raise unittest.SkipTest("traceability.json is not stored yet: run traceability.py --write")
        cls.stored = json.loads(T.STORED.read_text(encoding="utf-8"))
        cls.folders = [T.locate(folder, sub) for _, folder, sub, *_ in T.SERIES]
        cls.before = cls.digests()
        cls.fresh = T.build()

    @classmethod
    def digests(cls):
        return {str(p): hashlib.sha256(p.read_bytes()).hexdigest()
                for folder in cls.folders if folder is not None for p in sorted(folder.iterdir())}

    def series(self, prefix):
        names = [name for name in self.stored["series"] if name.startswith(prefix)]
        missing = [name for name in names if not self.fresh["series"].get(name, {}).get("available")]
        if missing or not names:
            self.skipTest("series not available here, nothing compared: " + ", ".join(missing or [prefix]))
        return names

    def test_closed_loop_series_are_reproduced(self):
        for name in self.series("closed_loop/"):
            self.assertEqual(self.fresh["series"][name], self.stored["series"][name], name)

    def test_article1_is_reproduced(self):
        for name in self.series("article1/"):
            self.assertEqual(self.fresh["series"][name], self.stored["series"][name], name)

    def test_article3_laboratory_is_reproduced(self):
        for name in self.series("lab03/"):
            self.assertEqual(self.fresh["series"][name], self.stored["series"][name], name)

    def test_article4_is_reproduced(self):
        for name in self.series("article4/"):
            self.assertEqual(self.fresh["series"][name], self.stored["series"][name], name)

    def test_article5_is_reproduced(self):
        for name in self.series("article5/"):
            self.assertEqual(self.fresh["series"][name], self.stored["series"][name], name)

    def test_article5_separates_the_two_simultaneous_tasks(self):
        self.series("article5/")
        groups = self.fresh["series"]["article5/series1"]["between_choice_and_execution"]["groups"]
        self.assertEqual(len(groups), 12)
        self.assertEqual(sum(g["episodes"] for g in groups.values()), 144)
        for name, group in groups.items():
            self.assertEqual(group["event_between_choice_and_check"], group["episodes"], name)
            self.assertEqual(group["two_simultaneous_tasks_recorded"], group["episodes"], name)
        tested = "atomic_revalidation"
        self.assertEqual(groups["relevant_task_finished / " + tested]["required_task_finished_between_choice_and_check"], 12)
        self.assertEqual(groups["relevant_task_finished / " + tested]["unrelated_task_finished_between_choice_and_check"], 0)
        self.assertEqual(groups["relevant_task_finished / " + tested]["rejected_before_execution"], 12)
        self.assertEqual(groups["unrelated_task_finished / " + tested]["unrelated_task_finished_between_choice_and_check"], 12)
        self.assertEqual(groups["unrelated_task_finished / " + tested]["required_task_finished_between_choice_and_check"], 0)
        self.assertEqual(groups["unrelated_task_finished / " + tested]["change_applied"], 12)
        self.assertEqual(sum(g["change_applied"] for n, g in groups.items() if n.endswith("precheck_control")), 72)

    def test_totals_and_levels(self):
        self.series("")
        self.assertEqual(self.fresh["totals"], self.stored["totals"])
        self.assertEqual(self.fresh["levels"], self.stored["levels"])
        totals = self.stored["totals"]
        self.assertEqual((totals["series_listed"], totals["assigned_tasks"], totals["tasks_with_records"]),
                         (24, 14312, 13379))
        self.assertEqual(totals["fully_traceable"], 0)
        self.assertEqual(totals["reached"], {"L1": 0, "L2": 1440, "L3": 144, "L4": 0, "L5": 0, "L6": 0, "L7": 0})

    def test_cited_numbers_of_the_closed_loop_series(self):
        names = self.series("closed_loop/")
        self.assertEqual(len(names), 4)
        expected = {"pilot1": (160, 16), "pilot2": (160, 0), "reservation": (800, 200), "contrast26": (320, 80)}
        preserved = {"pilot1": {"PI_phase": (0, 2), "Pstate": (0, 2)}, "pilot2": {},
                     "reservation": {"phase": (8, 40), "linked": (0, 40), "reactive": (0, 40)},
                     "contrast26": {"phase": (16, 80)}}
        for label, (answers, several) in expected.items():
            block = self.fresh["series"]["closed_loop/" + label]
            sets = block["phase_sets"]
            self.assertEqual((sets["estimator_answers"], sets["answers_with_several_admissible_phases"]),
                             (answers, several), label)
            self.assertEqual(sets["all_of_them_keep_the_regular_role"], several, label)
            for row in sets["replay_of_recorded_choices"].values():
                self.assertEqual(row["recorded_choice_reproduced"], row["of"], label)
            found = {policy: (row["preserved_under_every_admissible_phase"], row["answers"])
                     for policy, row in sets["own_policy_of_the_task"].items()
                     if "preserved_under_every_admissible_phase" in row}
            self.assertEqual(found, preserved[label], label)
            for row in sets["own_policy_of_the_task"].values():
                if "rule_D_equals_recorded_choice" in row:
                    self.assertEqual(row["rule_D_equals_recorded_choice"], row["answers"], label)
                    self.assertEqual(row["changed_under_the_regular_role_alone"], 0, label)
            facts = block["facts"]
            self.assertEqual(facts["source_reply_equal_to_plan_row"], block["assigned_tasks"], label)
            self.assertEqual(facts["recipient_rows_equal_to_relayed_service_reply"], facts["recipient_rows"], label)
            self.assertEqual(block["levels"]["L1"]["reached"], 0, label)
            self.assertEqual(block["levels"]["L7"]["reached"], 0, label)
            spans = block["between_choice_and_execution"]["consecutive_tasks_not_overlapping_on_coordinator_clock"]
            self.assertEqual(spans["pairs"], spans["of"], label)
        self.assertEqual(self.fresh["series"]["closed_loop/pilot1"]["between_choice_and_execution"]
                         ["tasks_with_planned_version_change"], 16)
        cells = {label: (self.fresh["series"]["closed_loop/" + label]["control_blocks"]
                         ["cells_with_identical_initial_state_for_every_policy"],
                         self.fresh["series"]["closed_loop/" + label]["control_blocks"]["cells"])
                 for label in expected}
        self.assertEqual(cells, {"pilot1": (20, 20), "pilot2": (20, 20), "reservation": (0, 160),
                                 "contrast26": (320, 320)})

    def test_reference_role_is_kept_in_a_separate_block(self):
        self.series("closed_loop/")
        for name in self.series("closed_loop/"):
            sets = self.fresh["series"][name]["phase_sets"]
            for key in ("own_policy_of_the_task", "direct_rule_on_the_same_inputs",
                        "policies_of_codex_on_every_such_answer"):
                self.assertNotIn("vs_reference", json.dumps(sets[key]), name + " " + key)
                self.assertNotIn("by_reference", json.dumps(sets[key]), name + " " + key)
            self.assertIn("with_reference_role_NOT_AVAILABLE_TO_CONTROLLER", sets)

    def test_no_machine_path_in_the_result_and_archives_untouched(self):
        text = json.dumps(self.fresh, ensure_ascii=False)
        self.assertEqual(re.findall(r"[A-Za-z]:[\\/]", text), [])
        self.assertEqual(self.digests(), self.before)
        loaded = {name.split(".")[0] for name in sys.modules}
        self.assertFalse(loaded & {"choice", "estimate", "hypotheses_v3", "workflow_phase_review", "admission"})
        for folder in self.folders:
            if folder is not None:
                self.assertEqual([p.name for p in folder.iterdir() if p.name.endswith(("-journal", "-wal", "-shm"))], [])


if __name__ == "__main__":
    unittest.main()
