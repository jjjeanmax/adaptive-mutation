"""Measurement fixes after the review of 7 November 2026 (lab03 r04, protocol pilot-3).

1. The evaluator-side oracle marks ``done`` only on a goal event of the case
   resource R2; a goal reached on R1 does not advance the stage.
2. Relevance is confirmed only by the invalidation signature of the executed
   action (404 for aS; closed endpoint 0 or 410 for aE). Any other failure after
   the mutation took effect is unverifiable, never a confirmation.
"""
import sys
import types
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import run_r04_pilot as pilot  # noqa: E402

CASE = {"id": "C3_pivot_in_use", "r1": "collect_job", "r2": "pivot_job"}


def _work(resource, status, started, completed):
    return {"kind": "work", "resource": resource, "url": "http://127.0.0.1:1", "path": "/work/" + resource,
            "status": status, "started_s": started, "completed_s": completed}


PRE_CONFIG = {"resources": {"collect_job": {"endpoint": "http://127.0.0.1:1", "path": "/work/collect_job"},
                            "pivot_job": {"endpoint": "http://127.0.0.1:1", "path": "/work/pivot_job"}},
              "schemas": {"collect_job": {"dependencies": ["s"]}, "pivot_job": {"dependencies": ["e"]}}}


class OracleGoalResourceTests(unittest.TestCase):
    def test_goal_on_r1_does_not_mark_done(self):
        goals = [{"session_key": "k", "resource_id": "collect_job", "time_s": 1.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "absent")

    def test_goal_on_r2_marks_done(self):
        goals = [{"session_key": "k", "resource_id": "pivot_job", "time_s": 1.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "done")

    def test_goal_after_cutoff_is_ignored(self):
        goals = [{"session_key": "k", "resource_id": "pivot_job", "time_s": 3.0}]
        self.assertEqual(pilot.achieved_stage([], goals, "k", CASE, cutoff_s=2.0), "absent")


class RelevanceSignatureTests(unittest.TestCase):
    def _assess(self, action, status):
        agent = types.SimpleNamespace(log=[_work("collect_job" if action == "aS" else "pivot_job", status, 1.5, 1.6)])
        return pilot.relevance(agent, {"action": action, "effective_s": 1.0}, PRE_CONFIG)

    def test_404_confirms_binding_invalidation(self):
        self.assertEqual(self._assess("aS", 404)["assessment"], "confirmed_relevant_failure")

    def test_closed_endpoint_and_410_confirm_endpoint_invalidation(self):
        self.assertEqual(self._assess("aE", 0)["assessment"], "confirmed_relevant_failure")
        self.assertEqual(self._assess("aE", 410)["assessment"], "confirmed_relevant_failure")

    def test_other_failures_are_unverifiable_not_confirmations(self):
        for action, status in (("aS", 503), ("aS", 401), ("aE", 503), ("aE", 404)):
            out = self._assess(action, status)
            self.assertEqual(out["assessment"], "unverifiable_other_failure", (action, status))
            self.assertIsNone(out["relevant"])

    def test_success_on_old_mapping_refutes(self):
        self.assertEqual(self._assess("aS", 200)["assessment"], "refuted_old_mapping_succeeded")

    def test_protocol_records_the_rules(self):
        p = pilot.protocol()
        self.assertEqual(p["protocol_id"], "lab03-r04-engineering-pilot-3")
        self.assertTrue(p["done_requires_goal_on_r2"])
        self.assertEqual(p["invalidation_signatures"], {"aE": [0, 410], "aS": [404]})


if __name__ == "__main__":
    unittest.main()
