"""Diagnostic exchange with the lab02 producer under its declared constraints (draft 2.1).

- unknown producer times stay null and are reported apart from malformed ones;
- a confirmed effect does not replace statistical support: partial state_support
  keeps the point/set unusable, diagnostics continue;
- the producer's resolved resource list is bound to entity/SID/epoch and registry
  version and is never widened by the consumer registry;
- missing observed versions stay unresolved; the configuration never substitutes them.
All numbers are fixture values (see test_integration_v3).
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import integration_v3 as integ  # noqa: E402
from tests.test_hypotheses_v2 import snap, use  # noqa: E402
from tests.test_integration_v3 import (CLOCK, CUTOFF, FIXTURE, NOW, P_Q3, RECEIVED, REG, UNCONFIGURED, adapt,  # noqa: E402
                                       c2_events, decide, envelope, v4_row)

EXAMPLE = Path(__file__).resolve().parents[1] / "config" / "producer_record_example_v3draft2.json"


class ProducerConstraintTests(unittest.TestCase):
    def test_unknown_times_stay_null_and_are_reported_separately(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row)
        env["original_timing"]["actual_admitted_at_interval"] = None
        env["original_timing"]["actual_computed_at_interval"] = None
        env["original_timing"]["proof_complete_interval"] = [0.5, 0.4]  # malformed
        rec = adapt(row, env)
        self.assertIn("timing_unknown:actual_admitted_at_interval,actual_computed_at_interval", rec["gate"]["hard_refusals"])
        self.assertIn("timing_invalid:proof_complete_interval", rec["gate"]["hard_refusals"])
        self.assertIsNone(rec["state_age_at_receipt_s"])
        out = decide("PI_six_point", c2_events(), rec)
        self.assertEqual(out["reason"], "state_gate_rejected")
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "aE")  # diagnostics survive

    def test_partial_support_keeps_point_and_set_unusable_but_diagnosable(self):
        row = v4_row(P_Q3, state=3)
        env = envelope(row, state_support={s: False for s in integ.STATES})
        rec = adapt(row, env)
        self.assertIn("point_state_support_unavailable", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["set_usable"])
        self.assertTrue(rec["candidate_reason"].startswith("set_support_unavailable:"))

    def test_producer_resource_list_is_never_widened(self):
        row = v4_row(P_Q3, state=3)  # consumer registry: scope-both -> collect_job, pivot_job, both_job
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": "s1", "source_epoch": "ep1",
                                                     "target_scope_id": "scope-both", "resources": ["pivot_job"],
                                                     "registry_version": "reg-producer-7"})
        rec = adapt(row, env)
        scope = rec["entity_scope"]
        self.assertEqual(scope["targets"], ["pivot_job"])
        self.assertEqual(scope["consumer_targets"], ["collect_job", "pivot_job", "both_job"])
        self.assertIn("consumer_targets_narrowed_to_producer_list", scope["notes"])
        self.assertIn("scope_registry_version_differs:reg-producer-7", scope["notes"])
        self.assertEqual((scope["server_session_id"], scope["source_epoch"]), ("s1", "ep1"))
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual(decide("PI_six_point", c2_events(), rec)["selected_action"], "aE")
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": "s1", "target_scope_id": "scope-both",
                                                     "resources": ["unknown_job"]})
        rec = adapt(row, env)
        self.assertIn("scope_unresolved", rec["gate"]["blocking"])
        self.assertIn("producer_resources_unknown_to_consumer:unknown_job", rec["entity_scope"]["notes"])
        env = envelope(row, entity_and_target_scope={"public_entity_id": "e1", "server_session_id": "s1", "target_scope_id": "scope-both",
                                                     "resources": []})
        self.assertIn("scope_unresolved", adapt(row, env)["gate"]["blocking"])

    def test_diagnostic_exchange_acts_on_nothing(self):
        row = v4_row(P_Q3, state=3)
        native = [{"event_id": "n1", "kind": "inventory", "target_scope_id": "scope-R2", "session_key": "s1", "received_s": 0.4,
                   "occurred_s": 0.39, "status": "ok", "observed_versions": {}}]  # no observed version -> unresolved
        out = integ.diagnostic_exchange(row, envelope(row), snap(c2_events()), native_events=native, received_s=RECEIVED,
                                        observation_cutoff_s=CUTOFF, controller_clock_domain=CLOCK, profile=UNCONFIGURED,
                                        registry=REG, clock=lambda: NOW)
        self.assertEqual((out["exchange_mode"], out["profile_status"], out["actions_executed"]), ("diagnostic", "unconfigured", []))
        self.assertFalse(out["automatic_defender_action_authorized"])
        self.assertEqual(out["bridge"]["events"], 0)
        self.assertEqual(out["bridge"]["unresolved"][0]["reason"], "version_unavailable:e")
        self.assertEqual(set(out["decisions"]), set(integ.POLICIES))
        for policy, d in out["decisions"].items():
            self.assertEqual(d["selected_action"], "a0", policy)
        self.assertEqual(out["decisions"]["PI_six_point"]["reason"], "profile_unconfigured")
        self.assertEqual(out["decisions"]["PI_six_point"]["phase_set_rule"]["diagnostic_action"], "aE")

    def test_bridged_event_keeps_its_source_epoch_and_a_foreign_epoch_does_not_bind(self):
        row = v4_row(P_Q3, state=3)
        row["identity"].update({"source_family": "api", "session_source_epoch": {"boot": "b1", "producer": "p1"}})
        row["session_key"] = integ.lab02_support_session_id(row["identity"])
        base = [use("collect_job", "u1", 0.2, session_key="s1"), use("collect_job", "u2", 0.3, session_key="s1")]

        def native(epoch):
            return [{"event_id": "n1", "kind": "inventory", "target_scope_id": "scope-R2", "session_key": "s1", "received_s": 0.4,
                     "occurred_s": 0.39, "status": "ok", "observed_versions": {"endpoint_version": 1}, "session_source_epoch": epoch}]

        kw = dict(received_s=RECEIVED, observation_cutoff_s=CUTOFF, controller_clock_domain=CLOCK, profile=FIXTURE, registry=REG,
                  clock=lambda: NOW)
        same = integ.diagnostic_exchange(row, envelope(row), snap(base), native_events=native({"boot": "b1", "producer": "p1"}), **kw)
        self.assertEqual(same["bridge"]["events"], 1)
        self.assertEqual(same["decisions"]["PI_six_point"]["phase_set_rule"]["diagnostic_action"], "aE")
        other = integ.diagnostic_exchange(row, envelope(row), snap(base), native_events=native({"boot": "b2", "producer": "p1"}), **kw)
        binding = other["decisions"]["PI_six_point"]["phase_set_rule"]["entity_binding"]
        self.assertEqual((binding["bound"], binding["epoch_foreign"]), (2, 1))
        self.assertEqual(other["decisions"]["PI_six_point"]["phase_set_rule"]["diagnostic_action"], "a0")
        self.assertEqual(other["actions_executed"], [])

    def test_example_producer_record_is_consistent_with_the_adapter(self):
        example = json.loads(EXAMPLE.read_text(encoding="utf-8"))
        self.assertTrue(example["fixture"])
        rec = integ.adapt_v4(example["v4_row"], example["envelope"], received_s=example["consumer"]["received_s"],
                             observation_cutoff_s=example["consumer"]["observation_cutoff_s"],
                             controller_clock_domain=example["consumer"]["controller_clock_domain"],
                             profile=FIXTURE, registry=REG)
        self.assertTrue(rec["gate"]["admissible"], rec["gate"]["reasons"])
        rec = integ.adapt_v4(example["v4_row"], example["envelope"], received_s=example["consumer"]["received_s"],
                             observation_cutoff_s=example["consumer"]["observation_cutoff_s"],
                             controller_clock_domain=example["consumer"]["controller_clock_domain"],
                             profile=UNCONFIGURED, registry=REG)
        self.assertEqual(rec["gate"]["blocking"], ["profile_unconfigured"])


if __name__ == "__main__":
    unittest.main()
