"""Runs the check programs of the independent reviewer (crosscheck/) and compares their key lines.

Evidence kind: computed model and a check of the programs on 127.0.0.1. Nothing here is a measurement.
"""
import re
import subprocess
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]


def run(name: str, timeout: int = 600) -> str:
    done = subprocess.run([sys.executable, "-B", "-X", "utf8", str(ARTICLE / "crosscheck" / name)],
                          cwd=str(ARTICLE), capture_output=True, text=True, encoding="utf-8", errors="replace",
                          timeout=timeout)
    if done.returncode != 0:
        raise AssertionError("%s: exit code %d\n%s\n%s" % (name, done.returncode, done.stdout[-2000:],
                                                           done.stderr[-2000:]))
    return done.stdout


class CrosscheckTest(unittest.TestCase):
    def test_schedule_equals_an_independent_model(self):
        out = run("schedule_model.py")
        self.assertIn("plan rows 240 blocks 30", out)
        self.assertIn("schedule cases compared with independent model: 1560 all equal", out)
        self.assertIn("all-0.8s actions: admitted 30 busy 30", out)

    def test_matching_is_a_maximum_matching(self):
        self.assertIn("cases 4000, greedy smaller than the maximum matching in 0", run("matching.py"))

    def test_indicators_recounted_from_raw_logs(self):
        out = run("metrics_recount.py")
        self.assertIn("mean C = 190/200 = 0.9500 CI ranks 125/4875 -> [172/200; 207/200]", out)
        self.assertIn("mean C = 188/200 = 0.9400 CI ranks 125/4875 -> [172/200; 206/200]", out)
        self.assertIn("percentile_interval(1..5000) = (125, 4875)", out)

    def test_old_address_count_equals_an_independent_recount(self):
        self.assertIn("runs compared: 24, differences: 0", run("old_address.py"))

    def test_unexpected_exception_leaves_consistent_evidence(self):
        out = run("crash_path.py")
        self.assertIn("run_series returned normally", out)
        self.assertIn("manifest counts: {'executed': 0, 'technical_failure': 1, 'not_started': 1}", out)
        self.assertIn("run.json status: technical_failure reason: unexpected JSONDecodeError", out)
        self.assertIn("SHA256SUMS.json exists: True", out)
        self.assertIn("verify verdict: incomplete", out)

    def test_full_check_of_run_records(self):
        out = run("strict_verify.py")
        self.assertIn("synthetic cases as expected: 18 of 18", out)
        self.assertIn("loopback series: {'executed': 8, 'technical_failure': 0, 'not_started': 0} verify: pass", out)
        self.assertIn("genuine loopback logs: 0 problems in 8 runs", out)

    def test_silent_connection_and_interruption(self):
        out = run("silent_connection.py")
        served = re.search(r"next request: served after ([0-9.]+) s: A", out)
        self.assertIsNotNone(served, out)
        self.assertLess(float(served.group(1)), 7.0)
        self.assertIn("run_series raised: KeyboardInterrupt", out)
        self.assertIn("counts {'executed': 0, 'technical_failure': 1, 'not_started': 1}", out)
        self.assertIn("run.json: technical_failure executor interrupted: KeyboardInterrupt", out)
        self.assertIn("SHA256SUMS: True", out)
        self.assertIn("verify: incomplete", out)


if __name__ == "__main__":
    unittest.main()
