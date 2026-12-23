"""Tests for joint/phase_direct.py (phase method against the direct rule; ledger48, disagreement48, approval49).

Run from analyses/claude_validation/article3:

    CV_MAIN_ROOT=<checkout of main c10df67> python -X utf8 -B -m unittest tests.test_joint_phase_direct -v

The class Rules uses synthetic values and needs no archive.  The classes Program and Altered need
the three series; they are skipped with a message when CV_MAIN_ROOT (or this branch) does not hold
them.  A skip is not a pass.  Program reruns the whole program once (it starts the driver in a
separate ``python -B -S`` interpreter in a private copy of the code of Codex) and compares the result
with joint/phase_direct.json.  Altered changes COPIES of primary files in a temporary directory and
checks that the recount detects the change.
"""
import json
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from joint import phase_direct as PD  # noqa: E402

FOLDERS = PD.series_folders()
SKIP = "series ledger48, disagreement48 and approval49 are not available (set CV_MAIN_ROOT to a checkout of main c10df67)"


class Rules(unittest.TestCase):
    def test_pair_class(self):
        self.assertEqual(PD.pair_class("S", "S"), "same")
        self.assertEqual(PD.pair_class("n", "0"), "same")
        self.assertEqual(PD.pair_class("0", "S"), "both_valid_different")
        self.assertEqual(PD.pair_class("n", "E"), "one_abstains_or_raises")
        self.assertEqual(PD.pair_class("x", "0"), "one_abstains_or_raises")
        self.assertEqual(PD.pair_class("n", "x"), "one_abstains_or_raises")

    def test_state(self):
        self.assertEqual(PD.state_of("P", "T"), "different")
        self.assertEqual(PD.state_of("T", "T"), "match")
        self.assertEqual(PD.state_of(None, "T"), "absent")
        self.assertEqual(PD.state_of("P", "P"), "conflict")

    def test_predict_canonical_records_agree(self):
        for series in PD.SERIES:
            packet = "none" if series != "approval49" else "none|none"
            for level in ("L0", "L1"):
                for code in ("q1", "q2", "q3", "q4", "q5"):
                    for facts in ("both", "reverse"):
                        p, d = PD.predict(series, level, ("ok", "P", "T", facts, "none", code, "recorded", packet))
                        self.assertEqual(PD.pair_class(p, d), "same", (series, level, code, facts, p, d))

    def test_predict_unclassifiable_record_in_state_different(self):
        p, d = PD.predict("ledger48", "L0", ("ok", "P", "T", "both", "none", "unknown_field", "recorded", "none"))
        self.assertEqual((p, d), ("n", "S"))
        p, d = PD.predict("ledger48", "L0", ("ok", "P", "T", "both", "none", "service_none", "recorded", "none"))
        self.assertEqual((p, d), ("n", "x"))
        p, d = PD.predict("ledger48", "L1", ("ok", "P", "T", "both", "none", "service_none", "recorded", "none"))
        self.assertEqual((p, d), ("n", "n"))
        # approval49: the service binding gate stops the late record of use for both methods
        p, d = PD.predict("approval49", "L0", ("ok", "P", "T", "both", "none", "used_after_cut", "recorded", "none|none"))
        self.assertEqual((p, d), ("n", "n"))
        # but not a record that is well linked and only unclassifiable
        p, d = PD.predict("approval49", "L0", ("ok", "P", "T", "both", "none", "two_fields", "recorded", "none|none"))
        self.assertEqual((p, d), ("n", "S"))

    def test_predict_approval_history(self):
        # confirmed transfer away from the target -> state different -> both act
        p, d = PD.predict("approval49", "L1", ("ok", "T", "T", "both", "none", "q1", "recorded", "short_T|T_confirm"))
        self.assertEqual((p, d), ("S", "S"))
        # cancelled transfer -> issued position = target -> both hold
        p, d = PD.predict("approval49", "L1", ("ok", "T", "T", "both", "none", "q5", "recorded", "short_T|T_cancel"))
        self.assertEqual((p, d), ("0", "0"))

    def test_non_integer_seed(self):
        p, d = PD.predict("ledger48", "L0", ("ok", "P", "T", "both", "none", "q1", "text", "none"))
        self.assertEqual((p, d), ("x", "S"))
        p, d = PD.predict("disagreement48", "L0", ("ok", "P", "T", "both", "none", "q4", "text", "none"))
        self.assertEqual(PD.pair_class(p, d), "same")

    def test_grid_size(self):
        self.assertEqual(PD.grid_size("ledger48"), 4 * 4 * 2 * 3 * 2 * 22 * 3 * 7)
        self.assertEqual(PD.grid_size("approval49"), 4 * 4 * 2 * 3 * 2 * 22 * 3 * 46)


@unittest.skipIf(FOLDERS is None, SKIP)
class Program(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = PD.compute()

    def test_stored_json_equals_recount(self):
        stored = PD.OUTPUT.read_bytes().decode("utf-8")
        self.assertEqual(stored, PD.dump(self.result))

    def test_all_checks_hold(self):
        failed = [c["check"] for c in self.result["checks"] if not c["holds"]]
        self.assertEqual(failed, [])

    def test_six_comparisons_equal_at_every_stage(self):
        for name in PD.SERIES:
            for key, c in self.result["recorded_comparisons"][name].items():
                for field in ("equal_proposed_candidate", "equal_admitted", "equal_applied_calls",
                              "equal_delivery_outcome", "equal_norm_outcome"):
                    self.assertEqual(c[field], 320, (name, key, field))
                self.assertEqual(c["differing_tasks"], [])

    def test_no_stored_absolute_paths(self):
        text = PD.OUTPUT.read_text(encoding="utf-8")
        self.assertNotIn(":\\\\", text)
        self.assertNotIn("F:/", text)
        self.assertNotIn("C:/", text)
        self.assertNotIn("\r\n", PD.OUTPUT.read_bytes().decode("utf-8"))

    def test_predicate_with_channel_clause_removed_is_detected(self):
        """An altered own statement of the condition must disagree with the driver."""
        tokens = PD.GRID_TOKENS["ledger48"]
        saved = dict(PD.SERVICE_VARIANTS["q4"])
        try:
            PD.SERVICE_VARIANTS["q4"]["direct"] = "acts"
            mismatches = 0
            for i, cell in enumerate(PD.grid_cells("ledger48")):
                if tuple(tokens[4 * i:4 * i + 2]) != PD.predict("ledger48", "L0", cell):
                    mismatches += 1
            self.assertGreater(mismatches, 0)
        finally:
            PD.SERVICE_VARIANTS["q4"].clear()
            PD.SERVICE_VARIANTS["q4"].update(saved)

    def test_divergence_points_refuses_a_changed_rule(self):
        root = PD.main_root()
        tmp = Path(tempfile.mkdtemp(prefix="pd_test_"))
        try:
            PD.make_copy(root, tmp)
            frozen = {f: h["sha256_lf"] for f, h in self.result["frozen_rules"]["files"].items()}
            target = tmp / PD.LOOP / "operation_control.py"
            target.write_bytes(target.read_bytes() + b"\n# changed\n")
            inputs = [dict(series="ledger48", **{k: e[k] for k in ("op", "who", "calls", "tick")})
                      for e in PD.recorded_inputs(FOLDERS["ledger48"])[:3]]
            with self.assertRaises(PD.CheckFailed):
                PD.divergence_points(inputs, copy_root=tmp, frozen=frozen)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


@unittest.skipIf(FOLDERS is None, SKIP)
class Altered(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp(prefix="pd_alt_"))
        self.folder = self.tmp / "approval49"
        shutil.copytree(FOLDERS["approval49"] / "observed", self.folder / "observed")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def rewrite(self, name, change):
        path = self.folder / "observed" / name
        lines = path.read_bytes().split(b"\n")
        done = False
        for i, line in enumerate(lines):
            if not line.strip():
                continue
            row = json.loads(line)
            new = change(row)
            if new is not None:
                lines[i] = json.dumps(new).encode()
                done = True
                break
        self.assertTrue(done)
        path.write_bytes(b"\n".join(lines))

    def phase_op(self):
        for line in (self.folder / "observed" / "truth.jsonl").read_bytes().splitlines():
            row = json.loads(line)
            if row.get("policy") == "phase":
                return row["identity"]["operation"]
        raise AssertionError("no phase episode")

    def test_original_copy_is_equal(self):
        comp, _, _ = PD.recorded_comparisons("approval49", self.folder)
        self.assertEqual(comp["phase/observable"]["equal_admitted"], 320)

    def test_changed_admitted_action_is_detected(self):
        op = self.phase_op()

        def change(row):
            if "entry" in row and row["identity"]["operation"] == op:
                row["entry"]["action"] = "aE" if row["entry"]["action"] != "aE" else "aS"
                return row
            return None
        self.rewrite("issued.jsonl", change)
        comp, _, _ = PD.recorded_comparisons("approval49", self.folder)
        self.assertEqual(comp["phase/observable"]["equal_admitted"], 319)

    def test_changed_applied_action_is_detected(self):
        op = self.phase_op()

        def change(row):
            if row["reply"]["kind"] == "apply" and row["reply"]["identity"]["operation"] == op:
                ans = row["reply"]["answer"]
                ans["applied"] = "aE" if ans["applied"] != "aE" else "aS"
                return row
            return None
        self.rewrite("calls.jsonl", change)
        comp, _, _ = PD.recorded_comparisons("approval49", self.folder)
        self.assertEqual(comp["phase/observable"]["equal_applied_calls"], 319)

    def test_repeated_operation_is_refused(self):
        path = self.folder / "observed" / "calls.jsonl"
        first = path.read_bytes().split(b"\n", 1)[0]
        path.write_bytes(path.read_bytes().rstrip(b"\n") + b"\n" + first + b"\n")
        with self.assertRaises(PD.CheckFailed):
            PD.recorded_inputs(self.folder)

    def test_removed_fragment_is_detected(self):
        op = self.phase_op()
        db_path = self.folder / "observed" / "recipient.sqlite"
        with sqlite3.connect(str(db_path)) as db:
            box, = db.execute("SELECT box FROM reservations WHERE operation=?", (op,)).fetchone()
            db.execute("DELETE FROM receipts WHERE box=? AND slot=(SELECT MIN(slot) FROM receipts WHERE box=?)",
                       (box, box))
        db.close()
        comp, _, _ = PD.recorded_comparisons("approval49", self.folder)
        self.assertLess(comp["phase/observable"]["equal_delivery_outcome"], 320)


class Absent(unittest.TestCase):
    def test_exit_status_2_without_series(self):
        tmp = tempfile.mkdtemp(prefix="pd_empty_")
        try:
            env = dict(os.environ, CV_MAIN_ROOT=tmp)
            proc = subprocess.run([sys.executable, "-X", "utf8", "-B", str(PD.HERE / "phase_direct.py")],
                                  env=env, capture_output=True, text=True)
            self.assertEqual(proc.returncode, 2, proc.stderr)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
