"""Executor without Docker: command wrapper, Docker command lines, and the run
orchestration on a loopback stand with real client processes."""
import os
import re
import subprocess
import tempfile
import unittest
from pathlib import Path

from support import ARTICLE, LocalStand, SHORT_OPTIONS, SHORT_TIMING, a1exec
import metrics


class FakeExec:
    def __init__(self, codes=None, error=None):
        self.codes, self.error, self.calls = dict(codes or {}), error, []

    def __call__(self, argv, **kwargs):
        self.calls.append(argv)
        if self.error:
            raise self.error
        code = self.codes.get(len(self.calls), 0)
        return subprocess.CompletedProcess(argv, code, stdout="", stderr="boom" if code else "")


class CommandTest(unittest.TestCase):
    def stand(self, fake):
        return a1exec.DockerStand(a1exec.Runner(None, fake), Path("unused"), dict(a1exec.DEFAULT_OPTIONS))

    def test_failures_of_commands_are_detected(self):
        with self.assertRaises(a1exec.CommandError) as caught:
            a1exec.Runner(None, FakeExec({1: 1})).run(["docker", "x"], timeout_s=1)
        self.assertIn("exit code 1: boom", str(caught.exception))
        with self.assertRaises(a1exec.CommandError) as caught:
            a1exec.Runner(None, FakeExec(error=subprocess.TimeoutExpired("docker", 1))).run(["docker"], timeout_s=1)
        self.assertIn("time limit", str(caught.exception))
        with self.assertRaises(a1exec.CommandError) as caught:
            a1exec.Runner(None, FakeExec(error=FileNotFoundError("docker"))).run(["docker"], timeout_s=1)
        self.assertIn("FileNotFoundError", str(caught.exception))
        self.assertEqual(a1exec.Runner(None, FakeExec({1: 1})).run(["docker"], timeout_s=1, check=False)["rc"], 1)

    def test_switch_uses_the_historical_three_commands(self):
        fake = FakeExec({2: 1})                       # B is not connected: tolerated by design
        records = []
        self.stand(fake).switch_to_b(records)
        self.assertEqual(fake.calls, [
            ["docker", "network", "disconnect", "adaptive_mtd_lab", "a1v_internal_a"],
            ["docker", "network", "disconnect", "adaptive_mtd_lab", "a1v_internal_b"],
            ["docker", "network", "connect", "--ip", "172.28.100.12", "--alias", "target",
             "adaptive_mtd_lab", "a1v_internal_b"]])
        self.assertEqual([r["rc"] for r in records], [0, 1, 0])
        self.assertEqual([r["error_tolerated_by_design"] for r in records], [False, True, False])
        self.assertTrue(all(r["start_mono_ns"] <= r["end_mono_ns"] for r in records))

    def test_reset_uses_the_historical_three_commands(self):
        fake = FakeExec({1: 1, 2: 1})
        records = []
        self.stand(fake).reset_to_a(records)
        self.assertEqual(fake.calls, [
            ["docker", "network", "disconnect", "adaptive_mtd_lab", "a1v_internal_b"],
            ["docker", "network", "disconnect", "adaptive_mtd_lab", "a1v_internal_a"],
            ["docker", "network", "connect", "--ip", "172.28.100.11", "--alias", "target",
             "adaptive_mtd_lab", "a1v_internal_a"]])

    def test_unplanned_command_errors_stop_and_keep_records(self):
        for failing, kept in ((1, 1), (3, 3)):
            records = []
            with self.assertRaises(a1exec.CommandError):
                self.stand(FakeExec({failing: 1})).switch_to_b(records)
            self.assertEqual(len(records), kept)
        records = []
        with self.assertRaises(a1exec.CommandError):
            self.stand(FakeExec({3: 125})).reset_to_a(records)
        self.assertEqual(records[-1]["rc"], 125)
        with self.assertRaises(a1exec.CommandError):         # docker itself missing, even where an error is tolerated
            self.stand(FakeExec(error=FileNotFoundError("docker"))).reset_to_a([])

    def test_compose_file_matches_the_stand_description(self):
        text = a1exec.COMPOSE.read_text(encoding="utf-8")
        for key, name in a1exec.DockerStand.CONTAINERS.items():
            self.assertTrue(name.startswith("a1v_"))
            block = text.split("container_name: %s\n" % name)[1].split("container_name:")[0]
            self.assertIn("ipv4_address: %s\n" % a1exec.DockerStand.IPS[key], block)
        self.assertIn("name: adaptive_mtd_lab", text)
        self.assertIn("subnet: 172.28.100.0/24", text)
        self.assertEqual(text.count("- target\n"), 1)
        build = re.search(r"build: (\S*services/gateway)", text).group(1)
        gateway = (a1exec.COMPOSE.parent / build).resolve()
        self.assertEqual(gateway, (a1exec.LAB / "services" / "gateway").resolve())
        self.assertTrue((gateway / "Dockerfile").exists() and (gateway / "app.py").exists())
        self.assertEqual(text.count("../:/executor:ro"), 2)
        self.assertNotIn("ports:", text)

    def test_gates_refuse_missing_evidence(self):
        with tempfile.TemporaryDirectory() as name:
            with self.assertRaises(a1exec.StopError):
                a1exec.gate(Path(name), "preflight.json")
            a1exec.write_json(Path(name) / "preflight.json", {"verdict": "fail"})
            with self.assertRaises(a1exec.StopError):
                a1exec.gate(Path(name), "preflight.json")


class LocalOrchestrationTest(unittest.TestCase):
    """Three short runs on 127.0.0.1.  This checks the program, it measures nothing."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.frozen = dict(a1exec.load_frozen())
        self.tolerance = 40_000_000 if os.name == "nt" else 5_000_000    # Windows clocks tick at 15.6 ms

    def tearDown(self):
        self.tmp.cleanup()

    def assignments(self, pairs):
        return [{"run_order": i + 1, "block": 1, "run_id": "local-%s-%s" % pair, "strategy": pair[0],
                 "mode": pair[1], "probe_phase_s": 0.03, "legitimate_phase_s": 0.07}
                for i, pair in enumerate(pairs)]

    def test_series_on_loopback_stand(self):
        stand = LocalStand(self.root, SHORT_OPTIONS)
        try:
            rows = self.assignments([("cached_ip", "switch"), ("refresh_after_failure", "switch"), ("gateway", "static")])
            manifest = a1exec.run_series(stand, self.root, "selftest", rows, self.frozen, SHORT_OPTIONS,
                                         timing=SHORT_TIMING)
            with self.assertRaises(FileExistsError):                      # an existing series is never reused
                a1exec.run_series(stand, self.root, "selftest", rows, self.frozen, SHORT_OPTIONS, timing=SHORT_TIMING)
        finally:
            stand.close()
        reasons = [r["reason"] for r in manifest["assignments"]]
        self.assertEqual(manifest["counts"], {"executed": 3, "technical_failure": 0, "not_started": 0}, reasons)
        series = self.root / "selftest"
        report = a1exec.verify_series(series, tolerance_ns=self.tolerance, allow_test_hooks=True)
        self.assertEqual((report["verdict"], report["problems"]), ("pass", []))
        self.assertEqual(report["counters"]["client_ok_unmatched"], 0)
        self.assertGreater(report["counters"]["direct_ok_matched_target"], 0)
        self.assertGreater(report["counters"]["gateway_ok_matched_gateway_log"], 0)
        strict = a1exec.verify_series(series, tolerance_ns=self.tolerance)   # hooks not allowed -> must fail
        self.assertIn("test hooks were active", " | ".join(strict["problems"]))

        result = metrics.analyse(series)
        self.assertIn("не измерение", result["evidence_kind"])
        cached = result["runs"]["local-cached_ip-switch"]
        self.assertEqual(cached["probe"]["ok_by_instance"]["B"], 0)        # the old binding stays unavailable
        self.assertIn(cached["probe"]["recovery"]["status"], ("censored",))
        self.assertGreater(cached["probe"]["L"], 0.5)
        self.assertEqual(cached["probe"]["resolver"]["calls"], 0)
        self.assertGreater(cached["legit"]["ok_by_instance"]["B"], 0)      # the gateway stream reaches B
        refresh = result["runs"]["local-refresh_after_failure-switch"]
        self.assertGreater(refresh["probe"]["ok_by_instance"]["B"], 0)
        self.assertEqual(refresh["probe"]["recovery"]["status"], "recovered")
        self.assertGreaterEqual(refresh["probe"]["resolver"]["calls"], 1)
        self.assertGreater(refresh["mutation"]["duration_ms"], 0)
        static = result["runs"]["local-gateway-static"]
        self.assertEqual(static["probe"]["ok_by_instance"]["B"], 0)
        self.assertGreater(static["probe"]["n_ok"], 0)
        self.assertIsNone(static["mutation"]["duration_ms"])
        for run in result["runs"].values():
            for role in ("probe", "legit"):
                self.assertEqual(sum(run[role]["outcomes"].values()), SHORT_TIMING["post_slots"])
        run = a1exec.read_json(series / "runs" / "local-cached_ip-switch" / "run.json")
        self.assertEqual(run["intervention"]["requested_mono_ns"], run["t0_mono_ns"] + SHORT_TIMING["intervention_ns"])
        self.assertEqual([c["rc"] for c in run["intervention"]["commands"]], [0, 1, 0])
        self.assertEqual(len(run["reset"]["commands"]), 3)
        self.assertGreaterEqual(run["cooldown"]["end_mono_ns"] - run["cooldown"]["start_mono_ns"],
                                SHORT_TIMING["cooldown_ns"])
        for name in ("network_before.json", "network_after.json", "gateway.slice.jsonl", "target_A.slice.jsonl",
                     "target_B.slice.jsonl", "probe.jsonl", "legit.jsonl", "probe_resolver.jsonl"):
            self.assertTrue((series / "runs" / "local-cached_ip-switch" / name).exists(), name)

    def test_technical_failure_stops_the_series_and_keeps_records(self):
        stand = LocalStand(self.root, SHORT_OPTIONS, fail_switch=True)
        try:
            rows = self.assignments([("cached_ip", "switch"), ("gateway", "static")])
            manifest = a1exec.run_series(stand, self.root, "selftest", rows, self.frozen, SHORT_OPTIONS,
                                         timing=SHORT_TIMING)
        finally:
            stand.close()
        self.assertEqual([r["status"] for r in manifest["assignments"]], ["technical_failure", "not_started"])
        self.assertIn("switch to B", manifest["assignments"][0]["reason"])
        series = self.root / "selftest"
        self.assertEqual(a1exec.read_json(series / "runs" / "local-cached_ip-switch" / "run.json")["status"],
                         "technical_failure")
        self.assertFalse((series / "runs" / "local-gateway-static").exists())
        report = a1exec.verify_series(series, tolerance_ns=self.tolerance, allow_test_hooks=True)
        self.assertEqual((report["verdict"], report["executed"], report["planned"]), ("incomplete", 0, 2))
        result = metrics.analyse(series)
        self.assertEqual(result["status_counts"], {"executed": 0, "technical_failure": 1, "not_started": 1})


if __name__ == "__main__":
    unittest.main()
