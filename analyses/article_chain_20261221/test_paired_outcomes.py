"""Constructed accounting tests only. No incident claims."""
from itertools import product
import unittest

from paired_outcomes import joint, paired, summarize


class JointTest(unittest.TestCase):
    def setUp(self):
        self.design = dict(study_id="sample", plan_sha256="a"*64, assignments=[])
        self.report = dict(schema="article5.terminal-evidence-report/1", study_id="sample",
                           plan_sha256="a"*64, evidence_origin="test_fixture", unplanned_records=[], rows=[])
        self.sla = []
        for i, p in enumerate(("hold", "method")):
            key = str(i)
            a = dict(study_id="sample", run_id="r", assignment_id=key, physical_episode_id=key,
                     episode_id=key, session_id=key, target_id="resource", context_id="workload",
                     goal_id="event", stage="test", policy_id=p, horizon=dict(start_ns=1, end_ns=9))
            self.design["assignments"].append(dict(a, block_id="pair", service_protocol_id="S"))
            self.sla.append(dict(a, plan_sha256="a"*64, service_protocol_id="S", S=1))
            self.report["rows"].append(dict(a, retained_in_assigned_denominator=True,
                chain=dict(status="not_verified"), terminal_outcome=dict(
                    Y=1-i, status=("goal_achieved_confirmed", "goal_not_observed_in_complete_horizon")[i])))

    def compute(self):
        return summarize(self.design, self.report, self.sla, reference="hold")

    def test_partial_identification_by_all_binary_completions(self):
        def fill(x):
            return (0, 1) if x is None else (x,)
        for a, b in product((0, 1, None), repeat=2):
            successes = {int(y == 0 and s == 1) for y, s in product(fill(a), fill(b))}
            self.assertEqual(set(fill(joint(a, b))), successes)
            differences = [x-y for x, y in product(fill(a), fill(b))]
            self.assertEqual(paired({0: a}, {0: b})["net_count_bounds"], [min(differences), max(differences)])

    def test_failed_chain_retained_no_claim_certified(self):
        self.sla.reverse()
        r = self.compute()
        self.assertFalse(r["empirical_claim_certified"])
        self.assertEqual(r["origin"], "test_fixture")
        self.assertEqual(r["J_minus_reference"]["method"]["net_count_bounds"], [1, 1])

    def test_coverage_gap_and_absent_service_keep_both_denominators(self):
        self.sla.pop()
        self.report["rows"][0]["terminal_outcome"] = dict(Y=None, status="unknown_incomplete_observation")
        r = self.compute()
        self.assertEqual(r["J_minus_reference"]["method"]["net_count_bounds"], [-1, 1])
        self.assertEqual(r["by_policy"]["method"]["J"]["unknown"], 1)

    def test_invalid_assignments_and_false_proof_are_rejected(self):
        for field, value in (("assignment_id", "0"), ("S", True), ("session_id", "0"),
                             ("plan_sha256", "b"*64), ("service_protocol_id", "other")):
            with self.subTest(field=field):
                original = self.sla[1]
                self.sla[1] = dict(original, **{field: value})
                with self.assertRaises(ValueError):
                    self.compute()
                self.sla[1] = original
        self.report["rows"][1]["terminal_outcome"]["status"] = "unknown_incomplete_observation"
        with self.assertRaises(ValueError):
            self.compute()
        self.report["rows"].pop()
        with self.assertRaises(ValueError):
            self.compute()

    def test_noncomparable_horizons_and_incomplete_blocks(self):
        a = self.design["assignments"][1]
        for change in (dict(block_id="other"), dict(goal_id="other"), dict(horizon=dict(start_ns=1, end_ns=10))):
            self.design["assignments"][1] = dict(a, **change)
            with self.assertRaises(ValueError):
                self.compute()

    def test_pairing_retains_known_half_and_requires_service_for_success(self):
        self.sla.pop(0)
        r = self.compute()
        self.assertEqual(r["by_policy"]["hold"]["J"]["no"], 1)
        self.assertFalse(r["external_independence_verified"])
        self.assertEqual(r["separate_organization_declared_rows"], 0)
        self.sla.clear()
        r = self.compute()
        self.assertEqual(r["J_minus_reference"]["method"]["net_count_bounds"], [0, 1])
