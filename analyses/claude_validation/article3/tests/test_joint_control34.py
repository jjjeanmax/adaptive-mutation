"""Tests for joint/control34_check.py (messages 04 and 05 of Codex, series control34).

Run from analyses/claude_validation/article3:

    python -B -m unittest tests.test_joint_control34 -v

The pure rules are tested first.  The class that reads the archive reruns the whole
program and compares it with joint/control34_check.json; it is skipped with a message
when the series is not found (set CV_MAIN_ROOT to a checkout of main, or bring the
branch up to main).  A skip is not a pass.
"""
import json
from pathlib import Path
import sys
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import control34_check as C  # noqa: E402

ROOT = C.locate()
BOTH = {("q0",): "a0", ("q1",): "aS", ("q2",): "aS", ("q3",): "aS", ("q4",): "a0", ("q5",): "aE",
        ("q0", "q1"): "a0", ("q0", "q2"): "a0", ("q0", "q3"): "a0", ("q0", "q4"): "a0", ("q0", "q5"): "a0",
        C.PHASES: "a0"}
BLIND = {key: "aE" for key in BOTH}


def row(role, answer, timely=True, mechanism="q5", mark=False, received=False, original=False):
    answers = {v: list(answer) for v in C.VARIANTS}
    return dict(node="n", pos=(1, 1, 1), mechanism=mechanism, probes=((1, 1, 1),), received_delegated=received,
                mark=mark, work="w", work_without_identifier="w", issued_answers=answers,
                applied_answers=answers if timely else {v: list(C.PHASES) for v in C.VARIANTS},
                timely=timely, reference_role=role, hidden_plan_condition="same", hidden_plan_role=int(role != "q0"),
                hidden_original_delegated=original)


class Rules(unittest.TestCase):
    def test_two_roles_keep_under_d_and_act_under_b(self):
        for rule, expected in (("codex", "a0"), ("D", "a0"), ("B", "aE")):
            self.assertEqual(C.propose(rule, ["q0", "q5"], True, BOTH), expected)
        for rule in C.RULES:
            self.assertEqual(C.propose(rule, ["q5"], True, BOTH), "aE")
            self.assertEqual(C.propose(rule, ["q0"], True, BOTH), "a0")

    def test_late_answer_keeps_the_configuration_on_both_sides(self):
        late = row("q5", ["q5"], timely=False)
        for rule in C.RULES:
            self.assertEqual(C.relation(late, "mandate", rule, BOTH), ("same", "a0", "a0"))
        # a policy that does not read the phase: rule D still keeps on a late answer,
        # the set function of Codex returns the constant; the class is "same" either way
        self.assertEqual(C.relation(late, "mandate", "codex", BLIND), ("same", "aE", "aE"))
        self.assertEqual(C.relation(late, "mandate", "D", BLIND), ("same", "a0", "a0"))

    def test_classes(self):
        self.assertEqual(C.relation(row("q0", ["q5"]), "mandate", "D", BOTH)[0], "extra")
        self.assertEqual(C.relation(row("q5", ["q0"]), "mandate", "D", BOTH)[0], "missed")
        self.assertEqual(C.relation(row("q5", ["q0", "q5"]), "mandate", "D", BOTH)[0], "missed")
        self.assertEqual(C.relation(row("q5", ["q0", "q5"]), "mandate", "B", BOTH)[0], "same")
        self.assertEqual(C.relation(row("q0", ["q0", "q5"]), "mandate", "B", BOTH)[0], "extra")
        self.assertEqual(C.relation(row("q4", ["q0"]), "mandate", "D", BOTH)[0], "same")

    def test_identical_inputs_cannot_both_follow_the_reference(self):
        pair = [row("q5", ["q0"]), row("q0", ["q0"])]
        for answer in (["q0"], ["q0", "q5"], ["q5"]):
            for rule in C.RULES:
                kinds = [C.relation(dict(r, applied_answers={v: answer for v in C.VARIANTS}), "mandate", rule, BOTH)[0]
                         for r in pair]
                self.assertEqual(sum(k == "same" for k in kinds), 1, (answer, rule))

    def test_frequency_counts_groups_not_rows(self):
        rows = [row("q5", ["q0"]), row("q0", ["q0"]), row("q0", ["q0"]),
                row("q3", ["q3"], mechanism="q3"), row("q0", ["q0"], mechanism="q3", received=True)]
        got = C.frequency(rows)
        plain = got["mechanism_probes_received"]
        self.assertEqual((plain["groups"], plain["groups_with_two_roles"], plain["rows_in_groups_with_two_roles"],
                          plain["pairs_of_rows_with_different_roles"]), (3, 1, 3, 2))
        kind = got["pairs_of_the_kind_of_message_05"]
        self.assertEqual((kind["incident_rows"], kind["incident_rows_with_timely_single_answer_q0"],
                          kind["of_them_with_a_regular_twin"], kind["cross_role_pairs"]), (2, 1, 1, 2))

    def test_observation_has_no_hidden_field(self):
        a, b = row("q5", ["q0"]), row("q0", ["q5"], original=True)
        self.assertEqual(C.observation(a, True), C.observation(b, True))
        self.assertNotEqual(C.observation(a, True), C.observation(dict(b, mark=True), True))
        self.assertEqual(C.observation(a), C.observation(dict(b, mark=True)))


@unittest.skipIf(ROOT is None, "series control34 not found: set CV_MAIN_ROOT or bring the branch up to main")
class Archive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = C.compute(ROOT)

    def test_same_as_stored(self):
        self.assertTrue(C.OUTPUT.is_file(), "control34_check.json is missing: run control34_check.py --write")
        stored = C.OUTPUT.read_bytes().decode("utf-8")
        self.assertEqual(json.loads(C.dump(self.result)), json.loads(stored))
        self.assertEqual(C.dump(self.result), stored.replace("\r\n", "\n"))

    def test_nothing_written_next_to_the_archive(self):
        for folder in (ROOT, ROOT.parent):
            self.assertFalse((folder / "__pycache__").exists(), folder.name)

    def test_direct_reading_equals_the_audit_of_codex(self):
        cross = self.result["cross_check"]
        self.assertTrue(cross["deadline_equal"])
        self.assertEqual((cross["proposal_cells_equal"], cross["proposal_cells"]), (336, 336))
        for node in C.NODES:
            part = cross["nodes"][node]
            self.assertEqual((part["rows_equal_to_audit_of_codex"], part["rows"]), (2400, 2400))
            self.assertEqual((part["compare_cells_equal"], part["compare_cells"]), (112, 112))
            self.assertTrue(part["index_hash_equal"] and part["schedule_hash_equal"])

    def test_numbers_of_message_04(self):
        cell = self.result["tables"]["observed_mtd"]["PI_phase"]["both"]
        self.assertEqual(cell["dependency"]["codex"]["counts"], [1600, 320, 480, 0])
        self.assertEqual(cell["mandate"]["codex"]["counts"], [1600, 160, 640, 0])
        self.assertEqual(cell["dependency"]["D"]["counts"], [1600, 320, 480, 0])
        self.assertEqual(cell["mandate"]["D"]["counts"], [1600, 160, 640, 0])
        self.assertEqual(cell["mandate"]["B"]["counts"], [1600, 480, 320, 0])
        cell = self.result["tables"]["observed"]["PI_phase"]["both"]
        self.assertEqual(cell["dependency"]["codex"]["counts"], [1603, 317, 480, 0])
        self.assertEqual(cell["mandate"]["codex"]["counts"], [1604, 157, 639, 0])
        pair = self.result["message04"]["observed_mtd"]
        self.assertEqual((pair["first"]["line"], pair["first"]["launch"], pair["first"]["task"]), (5, 1, 1))
        self.assertEqual((pair["second"]["line"], pair["second"]["launch"], pair["second"]["task"]), (8, 2, 1))
        self.assertTrue(pair["observations_identical"] and pair["both_timely"])
        self.assertEqual(pair["mandate_answers"], [["q5"], ["q5"]])
        self.assertEqual(pair["reference_roles_not_available_to_controller"], ["q0", "q5"])

    def test_rule_d_gives_the_counts_of_the_set_function(self):
        for node in C.NODES:
            for policy in C.POLICIES:
                for history, cell in self.result["tables"][node][policy].items():
                    for variant in C.VARIANTS:
                        self.assertEqual(cell[variant]["D"]["counts"], cell[variant]["codex"]["counts"])
                        self.assertEqual(sum(cell[variant]["B"]["counts"]), 2400)
                        if policy in ("PI_phase", "Pstate"):
                            self.assertEqual(cell[variant]["D"]["proposal_differs_from_set_function_of_codex"], 0)

    def test_agreement_without_the_phase(self):
        use = self.result["phase_use"]
        blind = sorted((p, h) for p in C.POLICIES for h, c in use[p].items() if c["agreement_uninformative"])
        self.assertEqual(len(blind), 15)          # PI_obs x 7, Prule x 7, PI_phase/none
        self.assertIn(("PI_phase", "none"), blind)
        self.assertTrue(all(c["same_table_in_every_history"] for c in use["Pstate"].values()))
        for node in C.NODES:
            for policy, history in blind:
                for variant in C.VARIANTS:
                    self.assertEqual(self.result["tables"][node][policy][history][variant]["codex"]["counts"],
                                     [2400, 0, 0, 0])
            for policy in ("PI_phase", "Pstate"):
                for history in use[policy]:
                    self.assertEqual(self.result["tables"][node][policy][history]["open"]["codex"]
                                     ["answer_proposes_a_change"], 0)

    def test_pairs_of_message_05(self):
        self.assertTrue(self.result["snippet_of_message_05"]["as_expected"])
        pairs = self.result["message05"]
        self.assertEqual([(p["node"], *p["sessions"], p["mechanism"]) for p in pairs],
                         [("observed", 29, 86, "q3"), ("observed", 23, 106, "q5"),
                          ("observed_mtd", 2, 45, "q3"), ("observed_mtd", 72, 201, "q5")])
        for p in pairs:
            q = p["mechanism"]
            self.assertTrue(p["work_identical"] and p["observation_with_marker_identical"]
                            and p["original_delegated_identical"] and p["both_issued_before_deadline"]
                            and p["both_applied_before_deadline"])
            self.assertEqual(p["mandate_answers"], [["q0"], ["q0"]])
            self.assertEqual(p["reference_roles_not_available_to_controller"], [q, "q0"])
            want = {"q3": "aS", "q5": "aE"}[q]
            for side in (p["first"], p["second"]):
                cell = side["proposals"]["both"]["PI_phase"]
                self.assertEqual(cell["issued_mandate"], dict(codex="a0", D="a0", B="a0"))
                self.assertEqual(cell["two_roles"], dict(codex="a0", D="a0", B=want))
                self.assertIsNone(side["executed_action"])
                self.assertIsNone(side["observed_outcome"])
            self.assertEqual(p["first"]["proposals"]["both"]["PI_phase"]["reference_role_not_available_to_controller"], want)
            self.assertEqual(p["second"]["proposals"]["both"]["PI_phase"]["reference_role_not_available_to_controller"], "a0")
            for policy in ("PI_phase", "Pstate"):
                for cell in p["against_reference"][policy].values():
                    self.assertEqual((cell["same"], cell["of"]), (1, 2))

    def test_frequency_of_identical_observations(self):
        for node in C.NODES:
            f = self.result["frequency"][node]
            plain = f["mechanism_probes_received"]
            self.assertEqual((plain["groups"], plain["groups_with_two_roles"], plain["rows_in_groups_with_two_roles"],
                              plain["rows"]), (75, 15, 1600, 2400))
            original = f["with_original_record"]
            self.assertEqual((original["groups"], original["groups_with_two_roles"],
                              original["regular_rows_in_groups_with_two_roles"],
                              original["incident_rows_in_groups_with_two_roles"]), (85, 5, 400, 200))
            kind = f["pairs_of_the_kind_of_message_05"]
            self.assertEqual((kind["of_them_with_a_regular_twin"], kind["incident_rows"]), (200, 1200))
            record = self.result["authority_record"][node]
            self.assertEqual((record["original_equals_function_of_plan_condition_and_role"],
                              record["signed_before_receipt_and_before_start"], record["rows"]), (2400, 2400, 2400))
            self.assertEqual((record["of_them_original_true_exactly_when_role_is_regular"],
                              record["rows_in_conditions_delegate_and_wrong"]), (800, 800))
            self.assertGreater(record["order_signed_after_start_of_pair_ns"][0], 0)
            self.assertGreater(record["work_started_after_order_signed_ns"][0], 0)
        self.assertEqual([len(self.result["late_rows"][node]) for node in C.NODES], [4, 0])


if __name__ == "__main__":
    unittest.main()
