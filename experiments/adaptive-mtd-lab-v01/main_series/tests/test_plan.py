"""Frozen protocol and plan: fingerprints, protocol numbers, rehearsal identifiers."""
import shutil
import tempfile
import unittest
from pathlib import Path

from support import a1exec, client


class PlanTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.frozen = a1exec.load_frozen()

    def test_fingerprints_and_size(self):
        f = self.frozen
        self.assertEqual(a1exec.sha256_bytes(f["protocol_raw"]), a1exec.PROTOCOL_SHA256)
        self.assertEqual(a1exec.sha256_bytes(f["plan_raw"]), a1exec.PLAN_SHA256)
        self.assertEqual(len(f["plan"]), 240)
        self.assertEqual(len({r["run_id"] for r in f["plan"]}), 240)
        self.assertEqual([r["run_order"] for r in f["plan"]], list(range(1, 241)))

    def test_timing_is_read_from_protocol(self):
        t = self.frozen["timing"]
        self.assertEqual((t["slots"], t["post_slots"]), (60, 40))
        self.assertEqual((t["horizon_ns"], t["intervention_ns"], t["interval_ns"], t["deadline_ns"]),
                         (30 * 10**9, 10 * 10**9, 5 * 10**8, 8 * 10**8))
        self.assertEqual((t["late_tolerance_ns"], t["cooldown_ns"], t["max_clock_uncertainty_ns"]),
                         (5 * 10**7, 2 * 10**9, 5 * 10**6))

    def test_changed_protocol_is_refused_and_crlf_copy_is_accepted(self):
        with tempfile.TemporaryDirectory() as name:
            lab = Path(name)
            for file in ("ARTICLE1_FINAL_PROTOCOL.json", "article1_final_plan.py"):
                shutil.copyfile(a1exec.LAB / file, lab / file)
            raw = self.frozen["protocol_raw"]
            (lab / "ARTICLE1_FINAL_PROTOCOL.json").write_bytes(raw.replace(b"\n", b"\r\n"))
            self.assertEqual(a1exec.load_frozen(lab)["protocol_raw"], raw)
            (lab / "ARTICLE1_FINAL_PROTOCOL.json").write_bytes(raw.replace(b'"blocks": 30', b'"blocks": 31'))
            with self.assertRaises(a1exec.StopError):
                a1exec.load_frozen(lab)
            (lab / "plan.json").write_bytes(self.frozen["plan_raw"].replace(b"cached_ip-static", b"cached_ip-switch", 1))
            (lab / "ARTICLE1_FINAL_PROTOCOL.json").write_bytes(raw)
            with self.assertRaises(a1exec.StopError):
                a1exec.load_frozen(lab, plan_path=lab / "plan.json")

    def test_cross_check_detects_plan_row_that_disagrees(self):
        f = self.frozen
        for key, value in (("run_horizon_s", 20.0), ("post_slots_per_client", 39), ("probe_phase_s", 0.5)):
            plan = [dict(r) for r in f["plan"]]
            plan[17][key] = value
            with self.assertRaises(a1exec.StopError):
                a1exec.cross_check(f["protocol"], plan, f["timing"])

    def test_rehearsal_is_outside_the_plan(self):
        rows = a1exec.rehearsal_assignments(self.frozen, "20261222")
        self.assertEqual(len(rows), 8)
        self.assertEqual({(r["strategy"], r["mode"]) for r in rows},
                         {(s, m) for s in self.frozen["protocol"]["strategies"] for m in ("static", "switch")})
        ids = {r["run_id"] for r in rows}
        self.assertEqual(len(ids), 8)
        self.assertFalse(ids & {r["run_id"] for r in self.frozen["plan"]})
        self.assertTrue(all(i.startswith("a1-rehearsal-20261222-") for i in ids))
        self.assertTrue(all(0 <= r["probe_phase_s"] < 0.5 and 0 <= r["legitimate_phase_s"] < 0.5 for r in rows))
        self.assertEqual(len({r["probe_phase_s"] for r in rows}), 1)
        a1exec.cross_check(dict(self.frozen["protocol"], planned_runs=8), rows, self.frozen["timing"])
        self.assertEqual(rows, a1exec.rehearsal_assignments(self.frozen, "20261222"))   # fixed order

    def test_client_arguments_carry_protocol_numbers(self):
        class Stand:
            def describe(self):
                return {"target_name": "target", "gateway_name": "gateway", "port": 8080}

            def extra_client_args(self):
                return []
        row = self.frozen["plan"][0]
        for role in ("probe", "legit"):
            args = a1exec.client_args(Stand(), role, row, 123, self.frozen["timing"], a1exec.DEFAULT_OPTIONS, "/out/x")
            pairs = dict(zip(args[::2], args[1::2]))
            self.assertEqual((pairs["--slots"], pairs["--interval-s"], pairs["--deadline-s"]), ("60", "0.5", "0.8"))
            self.assertEqual((pairs["--late-tolerance-s"], pairs["--horizon-s"]), ("0.05", "30.0"))
            self.assertEqual(pairs["--strategy"], row["strategy"] if role == "probe" else "gateway")
            parsed = client.build_parser().parse_args(["run", *args])
            phase = row["probe_phase_s"] if role == "probe" else row["legitimate_phase_s"]
            self.assertEqual(client.s_to_ns(parsed.phase_s), a1exec.to_ns(phase))

    def test_client_has_no_defaults_for_protocol_numbers(self):
        parser = client.build_parser()
        run = next(a for a in parser._subparsers._group_actions[0].choices.items() if a[0] == "run")[1]
        required = {a.dest for a in run._actions if a.required}
        for name in ("slots", "interval_s", "deadline_s", "late_tolerance_s", "horizon_s", "phase_s", "t0_ns",
                     "port", "target_name", "gateway_name"):
            self.assertIn(name, required)

    def test_source_snapshot_lists_executed_files(self):
        snap = a1exec.source_snapshot()
        for name in ("experiments/adaptive-mtd-lab-v01/main_series/executor/client.py",
                     "experiments/adaptive-mtd-lab-v01/main_series/executor/a1exec.py",
                     "experiments/adaptive-mtd-lab-v01/main_series/executor/stand/docker-compose.yml",
                     "experiments/adaptive-mtd-lab-v01/main_series/executor/stand/target/app.py",
                     "experiments/adaptive-mtd-lab-v01/main_series/analysis/metrics.py",
                     "experiments/adaptive-mtd-lab-v01/services/gateway/app.py",
                     "experiments/adaptive-mtd-lab-v01/ARTICLE1_FINAL_PROTOCOL.json"):
            self.assertIn(name, snap["files"])
        self.assertEqual(len(snap["combined_sha256"]), 64)


if __name__ == "__main__":
    unittest.main()
