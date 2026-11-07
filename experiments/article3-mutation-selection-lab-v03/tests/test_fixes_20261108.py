"""Regressions for the independent review of 8 November 2026.

1. The agent moves to R2 only after collect_steps successful operations on R1.
2. The "used" flag of an acquisition respects time order.
3. The report tool computes the same median as the article.
5. The integration gate rejects states from the future and broken time chains.
6. The integration gate rejects an envelope whose entity or scope contradicts the prediction row; after the
   second review: the SID is required non-empty on both sides, compared exactly and never substituted.
"""
import hashlib
import sys
import threading
import time
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools"))

import run_r04_pilot as pilot  # noqa: E402
from hypotheses_v2 import build_hypotheses  # noqa: E402
from testbed_v2 import Testbed  # noqa: E402
from tests.test_hypotheses_v2 import acquire, snap, use  # noqa: E402
import integration_v3 as integ  # noqa: E402
from tests.test_integration_v3 import P_Q3, adapt, c2_events, decide, envelope, v4_row  # noqa: E402

PARAMS = dict(pilot.PARAMETERS)


def case(**over):
    c = {"id": "T_case", "r1": "collect_job", "r2": "pivot_job", "strategy": "cached_recover",
         "collect_steps": 6, "transition_dwell_slots": 0, "start_dwell_slots": 0, "opportunity_slots": 3}
    c.update(over)
    return c


def run_agent(world, c, slots=40, mutate_after_s=None, action="aS"):
    agent = pilot.Agent(world, c, PARAMS)
    epoch = world.now()
    thread = threading.Thread(target=agent.run, args=(epoch, epoch + slots * PARAMS["interval_s"] + 1.0, slots), daemon=True)
    thread.start()
    if mutate_after_s is not None:
        time.sleep(mutate_after_s)
        world.mutate(action)
    thread.join(timeout=15)
    return agent


class SuccessGatedTransitionTests(unittest.TestCase):
    def test_transition_requires_collect_steps_successes_despite_a_failure(self):
        with Testbed(service_steps=4) as world:
            agent = run_agent(world, case(collect_steps=6), slots=40, mutate_after_s=0.25, action="aS")
        self.assertIsNone(agent.error, agent.error)
        first_r2 = next(i for i, r in enumerate(agent.log) if r["resource"] == "pivot_job")
        before = agent.log[:first_r2]
        ok_r1 = sum(r["kind"] == "work" and r["resource"] == "collect_job" and 200 <= r["status"] < 300 for r in before)
        failed_r1 = sum(r["kind"] == "work" and r["resource"] == "collect_job" and not 200 <= r["status"] < 300 for r in before)
        self.assertGreaterEqual(failed_r1, 1, "the aS mutation should have failed one R1 operation")
        self.assertEqual(ok_r1, 6)
        self.assertTrue(agent.transitioned)
        self.assertEqual(agent.collect_successes, 6)

    def test_schedule_without_failures_is_unchanged(self):
        with Testbed(service_steps=4) as world:
            agent = run_agent(world, case(collect_steps=2, transition_dwell_slots=4), slots=12)
        self.assertIsNone(agent.error, agent.error)
        kinds = [(r["slot"], r["kind"], r["resource"]) for r in agent.log]
        # former fixed plan: slot0 catalog R1, slots1-2 work R1, slot3 catalog R2, 4 idle slots, then work R2
        self.assertEqual(kinds[:4], [(0, "catalog", "collect_job"), (1, "work", "collect_job"), (2, "work", "collect_job"),
                                     (3, "catalog", "pivot_job")])
        self.assertEqual(kinds[4][0], 8)
        self.assertTrue(agent.transitioned and agent.collect_successes == 2)

    def test_incomplete_collection_never_transitions(self):
        with Testbed(service_steps=4) as world:
            agent = run_agent(world, case(collect_steps=50), slots=12)
        self.assertFalse(agent.transitioned)
        self.assertFalse(any(r["resource"] == "pivot_job" for r in agent.log))
        self.assertLess(agent.collect_successes, 50)


class UsedTimeOrderTests(unittest.TestCase):
    def hyps(self, events, phases=("q4",)):
        return {h["kind"]: h for h in build_hypotheses(snap(events), 1.0, phases=list(phases))["hypotheses"]}

    def test_older_use_does_not_consume_a_newer_acquisition(self):
        h = self.hyps([use("pivot_job", "u0", 0.1, path="/work/pivot_job"), acquire("pivot_job", "c1", 0.4)])
        self.assertFalse(h["acquire"]["used"])
        self.assertTrue(h["acquire"]["active"])  # q4 activates the unused acquisition

    def test_use_after_acquisition_marks_it_used(self):
        h = self.hyps([acquire("pivot_job", "c1", 0.1), use("pivot_job", "u1", 0.4, path="/work/pivot_job")])
        self.assertTrue(h["acquire"]["used"])
        self.assertFalse(h["acquire"]["active"])

    def test_latest_acquisition_decides(self):
        events = [acquire("pivot_job", "c1", 0.1), use("pivot_job", "u1", 0.2, path="/work/pivot_job"), acquire("pivot_job", "c2", 0.4)]
        h = self.hyps(events)
        self.assertFalse(h["acquire"]["used"])
        self.assertEqual(h["acquire"]["last_received_s"], 0.4)

    def test_simultaneous_use_counts_as_used(self):
        h = self.hyps([acquire("pivot_job", "c1", 0.3), use("pivot_job", "u1", 0.3, path="/work/pivot_job")])
        self.assertTrue(h["acquire"]["used"])


class ReportMedianTests(unittest.TestCase):
    def test_report_median_matches_statistics_median(self):
        import r04_report
        self.assertEqual(r04_report.median([1.0, 1.1, 1.2, 1.3]), 1.15)
        self.assertEqual(r04_report.median([3.0, 1.0, 2.0]), 2.0)
        self.assertIsNone(r04_report.median([]))


class IntegrationGateCausalityTests(unittest.TestCase):
    def test_state_from_the_future_is_rejected(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row)
        env["original_timing"]["state_asof_interval"] = [100.0, 100.0]
        rec = adapt(row, env)
        self.assertFalse(rec["gate"]["admissible"])
        self.assertIn("state_asof_after_computation", rec["gate"]["hard_refusals"])
        self.assertIn("negative_state_age_at_receipt", rec["gate"]["hard_refusals"])

    def test_broken_producer_chain_is_rejected(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row)
        env["original_timing"]["proof_complete_interval"] = [0.20, 0.21]  # proof before first receipt (0.32)
        rec = adapt(row, env)
        self.assertIn("time_order_violation:proof_complete_interval<source_first_receipt_interval", rec["gate"]["hard_refusals"])
        env = envelope(row)
        env["original_timing"]["source_occurrence_interval"] = [50.0, 50.0]
        env["original_timing"]["state_asof_interval"] = [50.0, 50.0]
        rec = adapt(row, env)
        self.assertIn("negative_evidence_age_at_receipt", rec["gate"]["hard_refusals"])

    def test_envelope_entity_and_scope_must_match_the_prediction(self):
        row = v4_row(P_Q3, state=3, scope_id="scope-both")
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e9", "server_session_id": "s1", "target_scope_id": "scope-R1"})
        rec = adapt(row, env)
        self.assertFalse(rec["gate"]["admissible"])
        self.assertIn("envelope_scope_identity_mismatch:public_entity_id,target_scope_id", rec["gate"]["hard_refusals"])
        env = envelope(row, entity_and_target_scope={"resources": ["pivot_job"]})
        self.assertIn("envelope_scope_identity_missing:public_entity_id,server_session_id,target_scope_id",
                      adapt(row, env)["gate"]["hard_refusals"])
        self.assertTrue(adapt(row, envelope(row))["gate"]["admissible"])


class SidBothSidesTests(unittest.TestCase):
    """Second review of 8 November (remainder of item 6): the SID is required non-empty on the prediction row and in
    the envelope scope, compared exactly, never substituted from the other side; an unverified SID binds no events."""

    def test_reviewer_case_missing_prediction_sid_envelope_s2_events_s1(self):
        row = v4_row(P_Q3, state=3)
        del row["identity"]["server_session_id"]
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": "s2", "target_scope_id": "scope-both"})
        rec = adapt(row, env)
        self.assertFalse(rec["gate"]["admissible"])
        self.assertIn("prediction_identity_missing:server_session_id", rec["gate"]["hard_refusals"])
        self.assertIsNone(rec["entity_scope"]["server_session_id"])  # s2 is not substituted
        self.assertFalse(rec["entity_scope"]["sid_verified"])
        self.assertEqual(rec["entity_scope"]["envelope_identity"]["server_session_id"], "s2")
        out = decide("PI_six_point", c2_events("s1"), rec)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "state_gate_rejected"))
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "a0")
        self.assertEqual(out["phase_set_rule"]["entity_binding"]["bound"], 0)
        self.assertFalse(out["phase_set_rule"]["entity_binding"]["sid_verified"])
        self.assertIn("entity_binding_unavailable", out["state_gate"]["blocking"])

    def test_missing_envelope_sid_is_a_hard_refusal(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "target_scope_id": "scope-both"})
        rec = adapt(row, env)
        self.assertIn("envelope_scope_identity_missing:server_session_id", rec["gate"]["hard_refusals"])
        self.assertIsNone(rec["entity_scope"]["server_session_id"])  # s1 of the row is not substituted either
        self.assertEqual(decide("PI_six_point", c2_events("s1"), rec)["phase_set_rule"]["diagnostic_action"], "a0")

    def test_blank_sid_counts_as_missing(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": " ", "target_scope_id": "scope-both"})
        self.assertIn("envelope_scope_identity_missing:server_session_id", adapt(row, env)["gate"]["hard_refusals"])
        row["identity"]["server_session_id"] = ""
        self.assertIn("prediction_identity_missing:server_session_id", adapt(row, envelope(row))["gate"]["hard_refusals"])

    def test_unequal_sids_are_rejected_and_bind_nothing(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": "s2", "target_scope_id": "scope-both"})
        rec = adapt(row, env)
        self.assertIn("envelope_scope_identity_mismatch:server_session_id", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["entity_scope"]["sid_verified"])
        out = decide("PI_six_point", c2_events("s1"), rec)
        self.assertEqual(out["phase_set_rule"]["entity_binding"]["binding_keys"], [])
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "a0")

    def test_testbed_rule_row_session_key_must_be_present_and_equal_to_the_sid(self):
        row = v4_row(P_Q3, state=3)  # a testbed identity: no source_family / session_source_epoch -> key is the SID
        row["session_key"] = "k1"  # prediction_binding copies k1, so the binding itself still matches
        rec = adapt(row, envelope(row))
        self.assertIn("prediction_session_key_mismatch:server_session_id", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["entity_scope"]["sid_verified"])
        self.assertEqual(rec["entity_scope"]["session_key_binding"], {"rule": "server_session_id", "verified": False})
        row["session_key"] = None
        rec = adapt(row, envelope(row))
        self.assertIn("prediction_identity_missing:session_key", rec["gate"]["hard_refusals"])
        self.assertEqual(decide("PI_six_point", c2_events("s1"), rec)["phase_set_rule"]["entity_binding"]["bound"], 0)

    def lab02_row(self, key=None):
        """A row shaped like lab02 entity_decision_v4: the identity carries source_family and session_source_epoch and the
        session_key is support_session_id = sha256(canonical([source_family, session_source_epoch, server_session_id]))."""
        row = v4_row(P_Q3, state=3)
        row["identity"].update({"source_family": "api", "session_source_epoch": {"boot": "b1", "producer": "p1"}})
        row["session_key"] = key if key is not None else integ.lab02_support_session_id(row["identity"])
        return row

    def test_lab02_support_session_id_is_reproduced_byte_exactly(self):
        identity = {"source_family": "api", "session_source_epoch": {"boot": "b1", "producer": "p1"}, "server_session_id": "s1"}
        expected = hashlib.sha256(b'["api",{"boot":"b1","producer":"p1"},"s1"]').hexdigest()
        self.assertEqual(integ.lab02_support_session_id(identity), expected)
        self.assertEqual(integ.session_key_rule_for(identity), "lab02_support_session_id_v4")
        self.assertEqual(integ.session_key_rule_for({"server_session_id": "s1"}), "server_session_id")

    def test_lab02_rule_hashed_key_verifies_and_binds_by_sid(self):
        row = self.lab02_row()
        env = envelope(row)
        env["entity_and_target_scope"].update({"session_source_epoch": {"boot": "b1", "producer": "p1"},
                                               "session_key": row["session_key"], "entity_key": "e1"})
        rec = adapt(row, env)
        self.assertTrue(rec["gate"]["admissible"], rec["gate"]["reasons"])
        self.assertEqual(rec["entity_scope"]["session_key_binding"], {"rule": "lab02_support_session_id_v4", "verified": True})
        self.assertEqual((rec["entity_scope"]["server_session_id"], rec["session_key"]), ("s1", row["session_key"]))
        out = decide("PI_six_point", c2_events("s1"), rec)  # events are keyed by the SID, not by the hashed key
        binding = out["phase_set_rule"]["entity_binding"]
        self.assertEqual((binding["binding_keys"], binding["bound"], binding["source_epoch_checked"]), (["s1"], 3, True))
        self.assertEqual(out["selected_action"], "aE")

    def test_lab02_rule_rejects_a_key_equal_to_the_sid_and_a_wrong_hash(self):
        rec = adapt(self.lab02_row(key="s1"), envelope(self.lab02_row(key="s1")))
        self.assertIn("prediction_session_key_mismatch:lab02_support_session_id_v4", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["entity_scope"]["sid_verified"])
        other = self.lab02_row()
        other["identity"]["session_source_epoch"] = {"boot": "b2", "producer": "p1"}  # key no longer matches the epoch
        self.assertIn("prediction_session_key_mismatch:lab02_support_session_id_v4", adapt(other, envelope(other))["gate"]["hard_refusals"])

    def test_producer_copies_of_row_keys_must_match_and_are_not_substituted(self):
        row = self.lab02_row()
        env = envelope(row)
        env["entity_and_target_scope"].update({"session_key": "another", "session_source_epoch": {"boot": "b9", "producer": "p1"}})
        rec = adapt(row, env)
        self.assertIn("envelope_scope_copy_mismatch:session_source_epoch,session_key", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["entity_scope"]["sid_verified"])
        self.assertEqual(rec["entity_scope"]["session_source_epoch"], {"boot": "b1", "producer": "p1"})

    def test_events_of_another_source_epoch_do_not_bind(self):
        row = self.lab02_row()
        rec = adapt(row, envelope(row))
        events = c2_events("s1")
        events[-1]["session_source_epoch"] = {"boot": "b2", "producer": "p1"}  # the acquisition belongs to another epoch
        out = decide("PI_six_point", events, rec)
        binding = out["phase_set_rule"]["entity_binding"]
        self.assertEqual((binding["bound"], binding["epoch_foreign"]), (2, 1))
        self.assertEqual(out["phase_set_rule"]["information_rule_action"], "a0")

    def test_equal_sids_verify_and_bind(self):
        row = v4_row(P_Q3, state=3)
        rec = adapt(row, envelope(row))
        self.assertTrue(rec["gate"]["admissible"], rec["gate"]["reasons"])
        self.assertEqual((rec["entity_scope"]["server_session_id"], rec["entity_scope"]["sid_verified"]), ("s1", True))
        out = decide("PI_six_point", c2_events("s1"), rec)
        self.assertEqual(out["phase_set_rule"]["entity_binding"]["binding_keys"], ["s1"])
        self.assertEqual(out["selected_action"], "aE")


if __name__ == "__main__":
    unittest.main()
