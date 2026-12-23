"""Reconciliation of the frozen plan with the repository: recount of old logs, no measurement."""
import json
import sys
import unittest
from pathlib import Path

sys.dont_write_bytecode = True
ARTICLE = Path(__file__).resolve().parents[1]
if str(ARTICLE) not in sys.path:
    sys.path.insert(0, str(ARTICLE))

import reconcile  # noqa: E402

STORED = ARTICLE / "reconcile.json"


class ReconcileTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.result = reconcile.build()

    def test_no_planned_assignment_has_a_log(self):
        r = self.result
        self.assertEqual(r["planned"], {"runs": 240, "blocks": 30, "by_mode": {"static": 120, "switch": 120},
                                        "distinct_ids": 240})
        self.assertEqual(r["executed_with_exact_identifier"], {"found": 0, "of": 240})
        self.assertEqual(r["tree"]["files_with_prefix"]["other"], [])
        self.assertEqual(r["tree"]["files_with_prefix"]["generator"], [reconcile.GENERATOR.as_posix()])
        self.assertEqual(r["tree"]["files_unreadable"], [])

    def test_historical_series_has_no_run_without_a_switch(self):
        h = self.result["historical"]
        self.assertEqual((h["registry_runs"], h["runs_with_switch_requested"], h["runs_without_switch"]), (96, 96, 0))
        self.assertEqual(h["runs_with_mutation_start_inside"], 96)
        self.assertEqual(h["agent_runs_overlapping_a_legit_run"], 0)

    def test_historical_series_has_no_independent_confirmation(self):
        h = self.result["historical"]
        self.assertEqual((h["client_files_total"], h["client_files_with_answering_instance_column"]), (96, 0))
        self.assertEqual((h["gateway_rows"], h["gateway_rows_with_run_or_client_key"]), (1861, 0))
        self.assertEqual(h["target_side_log_files"], [])
        self.assertFalse(h["target_service_writes_a_log"])

    def test_segments_before_and_after_the_switch(self):
        s = self.result["historical"]["segments_of_summary_runs"]
        self.assertEqual({k: (v["pre_successes"], v["pre_attempts"]) for k, v in s.items()},
                         {"adaptive": (300, 300), "cached": (300, 300), "legit": (300, 300)})
        self.assertEqual({k: (v["post_successes"], v["post_attempts"]) for k, v in s.items()},
                         {"adaptive": (1470, 1495), "cached": (0, 1495), "legit": (1498, 1498)})

    def test_stored_result_is_reproduced(self):
        if not STORED.is_file():
            self.skipTest("reconcile.json is absent: run python -B reconcile.py --write")
        stored = json.loads(STORED.read_text(encoding="utf-8"))
        fresh = json.loads(json.dumps(self.result))
        for data in (stored, fresh):
            data.pop("git_refs", None)                 # depends on what was fetched
            data["tree"].pop("files_scanned", None)    # depends on untracked files of the checkout
        self.assertEqual(stored, fresh)


if __name__ == "__main__":
    unittest.main()
