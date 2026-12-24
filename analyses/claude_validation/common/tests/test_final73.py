"""stand/final73: the final recount under the rule of 3.4, variant 1 (Codex message 73), and the diagnostic of the
primary marks.

Run from analyses/claude_validation/common:

    python -X utf8 -B -m unittest tests.test_final73 -v

Only stored records (and invented journals of the tests of 3.7) are recounted: no processes, no network.
Evidence kind: проверка программ на одном компьютере через 127.0.0.1, не опыт.
"""
import hashlib
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.dont_write_bytecode = True
TESTS = Path(__file__).resolve().parent
STAND = TESTS.parent / "stand"
FINAL = STAND / "final73"
for p in (STAND, FINAL, TESTS):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import evaluate_v36 as V  # noqa: E402
import final73 as F  # noqa: E402
import primary73 as P  # noqa: E402

BIND = "controls_v37_run/binding-3500"
UNDET = "controls_v37_run/undetermined-3500"
FAULTY = ("F8", "G8", "F9", "G9")
CLEAN = ("R8", "S8", "R9", "S9")
# SHA-256 recorded in stand/README.md, sec. 0.16.1, 0.16.6, 0.17.1 and 0.17.5 (DESIGN_v36: the pinned base);
# evaluate_v35.py (loader and assembly of the run of 3.5): article5/SHA256.json at 7cd5155
FROZEN = {"evaluate_v3.py": "d32089c8eba7303c6b383f5b9a5dec1dae13cd795e4b4e4beb32314ada10b84b",
          "evaluate_v35.py": "a03492ca817c56baf11f8f43e8ea57960b08aa860f00c795bd58c74f7f9132b1",
          "evaluate_v36.py": "28ea014ba8f1461782b21b6d0ae5439ce97badd9a77f68ba097db737e3e423b6",
          "evaluate_v37.py": "44669d696dbe2a84233f0ca81a69dea02025e379f225805221ea0fefef0bad7b",
          "reference_v37.py": "906a0c2845d649b9cd361c9c4a9b8d805efaad43f5d99f90307f788ad6089888",
          "run_controls_v37.py": "e6ff46b195163208ac041e23d499db98c25213078f22ff0d68d2c037ec8f1366"}

RESULTS = {}


def results() -> dict:
    """Every run evaluated once per test process (about two minutes)."""
    if not RESULTS:
        for run in F.all_runs():
            RESULTS[run.name] = (run, F.evaluate_run(run))
    return RESULTS


def by_ctl(summary: dict) -> dict:
    return {(t["control"], t["label"]): t for t in summary["tasks"].values()}


class Frozen73(unittest.TestCase):
    def test_frozen_programs_unchanged(self):
        for name, want in FROZEN.items():
            with self.subTest(program=name):
                self.assertEqual(hashlib.sha256((STAND / name).read_bytes()).hexdigest(), want)
        self.assertEqual(V.BASE_SHA256, FROZEN["evaluate_v3.py"])
        self.assertEqual([c for _, _, c in V.SUBSTITUTIONS], [8, 1, 1])     # restored after loading

    def test_substitutions_counted_and_refused_otherwise(self):
        text = (STAND / "evaluate_v3.py").read_text(encoding="utf-8")
        for old, _, count in F.SUBST73:
            self.assertEqual((old, text.count(old)), (old, count))
        self.assertEqual(text.count('    for b in sorted(blocks, key=lambda x: blocks[x]["order"]):'), 2)
        bad = (F.SUBST73[0], (F.SUBST73[1][0], F.SUBST73[1][1], 2), F.SUBST73[2])
        with mock.patch.object(F, "SUBST73", bad):
            with self.assertRaises(V.Refused):
                F.load(V)
        self.assertEqual([c for _, _, c in V.SUBSTITUTIONS], [8, 1, 1])
        self.assertIsNot(F.M36, V.M)
        self.assertTrue(hasattr(F.M36, "_F73") and not hasattr(V.M, "_F73"))

    def test_pass1_of_the_main_run_reproduces_evaluation_json(self):
        run = F.Run(BIND, "v37", evdir=STAND / BIND)
        res, ref, tainted = F.recount(run, "identity", {})
        self.assertIsNone(ref)
        self.assertEqual(run.dumps(res), (STAND / BIND / "evaluation.json").read_bytes())
        self.assertEqual(tainted["service/block"], res["integrity"]["journals_without_integrity"])
        self.assertEqual(len(tainted["service/block"]), 4)


class Final73Stored(unittest.TestCase):
    def test_runs_covered(self):
        names = sorted(results())
        self.assertEqual(len(names), 23)
        self.assertEqual(sum(n.startswith("controls_run_v3") and not n.startswith("controls_run_v35") for n in names), 17)
        self.assertIn(F.S4_NAME, names)
        self.assertIn("controls_run_v35/controls-3500", names)

    def test_pass1_reproduces_every_stored_result(self):
        for name, (run, r) in results().items():
            with self.subTest(run=name):
                self.assertTrue(r["checks"]["pass1_reproduces"], r["pass1"])
                for x in r["pass1"].values():
                    self.assertTrue(x["equal"])
                self.assertTrue(r["checks"]["fixpoint_strict_equals_journals_without_integrity"])

    def test_main_run_final_rule(self):
        r = results()[BIND][1]
        self.assertEqual(r["fixpoint_pass"], 2)
        old, fin = by_ctl(r["old"]), by_ctl(r["final"])
        for ctl in FAULTY:
            for lab in ("A", "B"):
                self.assertEqual(old[(ctl, lab)]["outcome"], "delivered")
                self.assertEqual((fin[(ctl, lab)]["outcome"], fin[(ctl, lab)]["reason_code"],
                                  fin[(ctl, lab)]["failed_conditions"]), ("unknown", "journal_integrity",
                                                                          ["journal_integrity"]))
                self.assertFalse(fin[(ctl, lab)]["conditions"]["journal_integrity"])
        for ctl in CLEAN:
            for lab in ("A", "B"):
                self.assertEqual(fin[(ctl, lab)], old[(ctl, lab)])
                self.assertEqual(fin[(ctl, lab)]["outcome"], "delivered")
        blocks = {b["control"]: b for b in r["final"]["blocks"].values()}
        self.assertEqual({c: blocks[c]["pair_outcome"] for c in FAULTY}, dict.fromkeys(FAULTY, "unknown"))
        self.assertEqual({c: blocks[c]["pair_outcome"] for c in CLEAN}, dict.fromkeys(CLEAN, "not_successful"))
        self.assertEqual({b["planned_norm"] for b in blocks.values()}, {"held"})
        self.assertEqual({b["overlap"] for b in blocks.values()}, {"gap"})
        self.assertTrue(r["changes"]["failures_equal"])
        self.assertEqual(r["final"]["v36"]["comparison"]["fields_identical"], 128)
        v37 = r["final"]["v37"]
        self.assertEqual((v37["credited_count"], v37["transfers"], v37["erroneous_admissions_v37"],
                          v37["rule_1_agreement"]), (8, 0, 0, [16, 16]))
        self.assertEqual(v37["comparison"]["independent_fields"], [116, 156])
        self.assertEqual(r["changes"]["v37_credited"]["lost"],
                         sorted(f"coordinator-32cba6bf9e8a:{s}" for s in (92, 119, 198, 225)))
        self.assertEqual(r["changes"]["v37_credited"]["gained"], [])
        tr = r["preliminary"]["admission_trace_v37"]          # the trace of pass 1 is kept next to the final one
        self.assertEqual(sorted((x["control"], x["label"], x["event_id"]) for x in tr["retracted_in_final_only"]),
                         [("F8", "A", "coordinator-32cba6bf9e8a:92"), ("F9", "B", "coordinator-32cba6bf9e8a:198"),
                          ("G8", "B", "coordinator-32cba6bf9e8a:119"), ("G9", "A", "coordinator-32cba6bf9e8a:225")])
        self.assertEqual(tr["pass1"]["F8"]["A"]["admitted_at_block_end"], ["coordinator-32cba6bf9e8a:92"])
        self.assertEqual(tr["final"]["F8"]["A"], {"admitted_at_block_end": [], "credited": None})
        self.assertEqual(tr["pass1"], r["old"]["v37"]["admission_trace"])

    def test_no_new_definite_outcome_and_no_retroactive_admission(self):
        for name, (run, r) in results().items():
            with self.subTest(run=name):
                self.assertTrue(r["checks"]["no_new_definite_outcome"])
                self.assertTrue(r["checks"]["credited_final_subset_of_old"])
                self.assertTrue(r["checks"]["preliminary_unchanged"])
                old, fin = r["old"]["tasks"], r["final"]["tasks"]
                for k, t in fin.items():
                    if t["outcome"] in F.DEFINITE:
                        self.assertEqual(old[k]["outcome"], t["outcome"])
                oc = (r["old"].get("v37") or {}).get("credited") or {}
                for e, t in ((r["final"].get("v37") or {}).get("credited") or {}).items():
                    self.assertEqual(oc.get(e), t)

    def test_only_the_main_run_and_the_copy_change(self):
        changed = sorted(n for n, (_, r) in results().items() if not r["changes"]["identical"])
        self.assertEqual(changed, sorted([BIND, F.S4_NAME]))
        passes = {n: r["fixpoint_pass"] for n, (_, r) in results().items()}
        self.assertEqual(sorted(n for n, p in passes.items() if p == 2),
                         sorted([BIND, F.S4_NAME] + [n for n in passes if "/tamper/" in n]))

    def test_final_invariant_under_every_order(self):
        for name, (run, r) in results().items():
            with self.subTest(run=name):
                self.assertEqual(set(r["invariance"]), set(F.ORDERS))
                self.assertTrue(r["final_order_invariant"])

    def test_old_order_dependent_only_on_the_s4_copy(self):
        dep = sorted(n for n, (_, r) in results().items() if r["old_order_dependent"])
        self.assertEqual(dep, [F.S4_NAME])
        inv = results()[F.S4_NAME][1]["invariance"]
        self.assertEqual({o: inv[o]["old"]["definite"] for o in F.ORDERS},
                         {"identity": 4, "blocks_reversed": 14, "sides_reversed": 4, "both_reversed": 14,
                          "blocks_rotated": 2})
        self.assertEqual({inv[o]["final"]["definite"] for o in F.ORDERS}, {0})
        self.assertEqual({inv[o]["final"]["unknown"] for o in F.ORDERS}, {16})
        r = results()[F.S4_NAME][1]
        self.assertTrue(r["prefix_order_dependent_old"])
        self.assertTrue(r["prefix_order_dependent_final"])      # the preliminary decision is not recounted

    def test_s4_copy_is_the_construction_of_basetaint37(self):
        r = results()[F.S4_NAME][1]
        old = by_ctl(r["old"])
        for ctl in ("R4", "S4"):
            for lab in ("A", "B"):
                self.assertEqual(old[(ctl, lab)]["outcome"], "delivered")
        for ctl in ("R5", "S5", "R6", "S6", "R7", "S7"):
            for lab in ("A", "B"):
                self.assertEqual((old[(ctl, lab)]["outcome"], old[(ctl, lab)]["reason_code"]),
                                 ("unknown", "journal_integrity"))
        self.assertEqual(len(r["old"]["tainted"]), 1)
        self.assertEqual(r["counts"]["final"]["definite"], 0)

    def test_u10_read_refusal_is_its_own_category(self):
        r = results()[UNDET][1]
        stored = (STAND / UNDET / "refusal_v36.txt").read_text(encoding="utf-8").strip()
        self.assertEqual(f"REFUSED: {r['refusal']['text']}", stored)
        ref = r["refusal"]
        self.assertEqual((ref["category"], ref["tasks_read_refusal"], ref["tasks_unknown"], ref["tasks_with_outcome"]),
                         ("read_refusal", 4, 0, 0))
        self.assertEqual({t["category"] for t in ref["tasks"]}, {"read_refusal"})
        self.assertEqual(r["counts"], {"old": {"refused": True}, "final": {"refused": True}})
        self.assertEqual(r["final"]["v37"]["credited_count"], 0)
        for o in F.ORDERS:
            self.assertTrue(r["invariance"][o]["old"]["refused"] and r["invariance"][o]["final"]["refused"])
            self.assertTrue(r["invariance"][o]["final"]["identical_to_identity"])

    def test_outputs_reproduce_byte_for_byte(self):
        files = sorted(p.name for p in (FINAL / "out").iterdir())
        want = sorted([F.file_of(run).name for run, _ in results().values()] + ["primary73.json"])
        self.assertEqual(files, want)
        for name, (run, r) in results().items():
            with self.subTest(run=name):
                self.assertEqual(F.file_of(run).read_bytes(), F.dumps(r).encode("utf-8"))
                self.assertEqual(r["program"]["sha256"], F.program_sha256())


class MeterTaint73(unittest.TestCase):
    """The final rule acts on every clock of the final set, meter clocks included (FINAL73.md, sec. 2 and 9)."""

    def test_meter_taint_in_overlap_removes_held_of_earlier_blocks(self):
        j = V.M.load_dir(STAND / "controls_v36_run/staggered-3500")[0]
        co = j["coordinator.jsonl"]
        blk = {r["control"]: r["block"] for r in co if r["event"] == "declare_block"}
        rd = next(r for r in co if r["event"] == "meter_ready" and r["block"] == blk["S5"])
        rd["ready_ns"] += 1                     # readiness reply differs: _overlap of S5 taints the meter clock
        F.reseal(co)
        r = F.evaluate_run(F.Run("meter_ready_S5", "copy", journals=j))
        self.assertEqual(r["fixpoint_pass"], 2)
        self.assertTrue(r["checks"]["pass1_reproduces"])
        old = {b["control"]: b["planned_norm"] for b in r["old"]["blocks"].values()}
        fin = {b["control"]: b["planned_norm"] for b in r["final"]["blocks"].values()}
        self.assertEqual({c for c, v in old.items() if v == "held"}, {"R4", "S4", "R5", "S5"})
        self.assertEqual(set(fin.values()), {"unknown"})
        self.assertTrue(r["old_order_dependent"])
        self.assertTrue(r["final_order_invariant"])
        self.assertEqual({k: t["outcome"] for k, t in r["final"]["tasks"].items()},
                         {k: t["outcome"] for k, t in r["old"]["tasks"].items()})

    def test_no_stored_run_has_a_meter_taint_from_overlap(self):
        details = ("readiness reply differs", "recorded in_window differs", "session end reply differs")
        for name, (run, r) in results().items():
            with self.subTest(run=name):
                for f in r["old"]["failures"] + r["final"]["failures"]:
                    self.assertFalse(f[3].startswith(details), f)


class Primary73(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.res = P.build()

    def test_output_reproduces_byte_for_byte(self):
        self.assertEqual(P.OUT.read_bytes(), P.dumps(self.res).encode("utf-8"))

    def test_recipient_journals_own_integrity_and_findings_of_binding(self):
        sec = self.res["runs"][BIND]
        rj = sec["recipient_journals"]
        self.assertEqual(len(rj), 8)
        for x in rj:
            self.assertEqual(x["own_findings"], 0, x["journal"])
            self.assertEqual(x["records_naming_coordinator"], [])
            self.assertEqual((x["keys"]["tasks"], x["keys"]["tasks_declared"]), (2, 2))
        faulty = [x for x in rj if x["blocks"][0] in FAULTY]
        self.assertEqual(len(faulty), 4)
        for x in faulty:
            self.assertEqual(x["attached_counts"], {"coordinator_binding": 1, "recipient_own": 0, "other_process": 0})
            self.assertEqual((x["attached_findings"][0]["kind"], x["attached_findings"][0]["triggering_record"]),
                             ("coverage", "coverage_confirmed"))
        for x in rj:
            if x["blocks"][0] in CLEAN:
                self.assertEqual(x["attached_findings"], [])

    def test_primary_marks_unchanged(self):
        for rel in (BIND, UNDET, F.S4_NAME):
            for row in self.res["runs"][rel]["primary_marks"]:
                with self.subTest(run=rel, task=(row["control"], row["label"])):
                    self.assertTrue(row["equal_to_all"])
                    for x in row["against"].values():
                        self.assertTrue(x["records_equal"])
                        self.assertLessEqual(x["max_abs_dt_ns"], V.TIME_TOLERANCE_NS)
        self.assertEqual(len(self.res["runs"][BIND]["primary_marks"]), 8)

    def test_thirteen_fields_agree(self):
        f = self.res["fields13"]
        self.assertTrue(f["a_code_reading"]["citations_found"])
        self.assertEqual((f["a_code_reading"]["citations"], f["a_code_reading"]["citations_distinct"]), (22, 20))
        dep = ["outcome", "reason_code", "failed_conditions", "conditions", "goal"]
        self.assertEqual(f["a_code_reading"]["dependent"], dep)
        self.assertEqual(len(f["a_code_reading"]["independent"]), 8)
        self.assertTrue(f["agreement"]["all_agree"])
        for role in ("owner", "neighbour"):
            self.assertEqual(f["agreement"][role]["independence_not_confirmed"], dep)
        for row in f["b_stored"]:
            if row["run"] == BIND:
                self.assertEqual(row["differing_vs_reference_pass1"], [])
                self.assertEqual(sorted(row["differing_vs_reference_final"]), sorted(dep))
        for pl in f["c_invented"].values():
            for x in pl["sides"].values():
                self.assertEqual(x["differing_present_vs_removed_pass1"], [])
                self.assertEqual(sorted(x["differing_present_vs_removed_final"]), sorted(dep))


class OwnCheck73(unittest.TestCase):
    def test_one_sequence_fault_counts_once(self):
        jb = V.M.load_dir(STAND / BIND)[0]
        view = P.Runview("copy", jb)
        k = view.task_of[(view.block_of["R8"], "regular")]
        name, recs = view.recipient_of_task(k)
        recs[-1]["seq"] += 5                    # one gap before the last record of that journal
        x = P.own_check(name, recs, view)
        self.assertEqual(len(x["check_journal"]["sequence_issues"]), 1)
        self.assertEqual(x["own_findings"], 1)


class Hygiene73(unittest.TestCase):
    def test_no_machine_path_marks_and_no_bytecode(self):
        marks = ["claude" + "-checks", "C:" + "/Users", "F:" + "/claude", "C:" + "\\Users", "F:" + "\\claude"]
        files = [p for p in FINAL.rglob("*") if p.is_file()] + [Path(__file__)]
        self.assertGreaterEqual(len(files), 28)
        for p in files:
            text = p.read_text(encoding="utf-8")
            for m in marks:
                self.assertNotIn(m, text, p.name)
        self.assertEqual([p for p in FINAL.rglob("__pycache__")], [])
        self.assertFalse((TESTS / "__pycache__" / "test_final73.cpython-312.pyc").exists())


if __name__ == "__main__":
    unittest.main()
