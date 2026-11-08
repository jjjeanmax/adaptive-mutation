"""Contract tests only: constructed states are never experimental observations."""
from __future__ import annotations

import copy
import unittest

from adapter import MODEL_SHA256, METHOD_SHA256
from controller import (state_contract, check_state, public_snapshot, decide,
                        PRIMARY_VARIANT, MAX_STATE_AGE_S)


def estimate(q=0):
    return {
        "variant": PRIMARY_VARIANT, "model_sha256": MODEL_SHA256,
        "method_sha256": METHOD_SHA256, "source_mask": [1, 0, 0],
        "q_hat": q, "unknown": False, "b": [.2, .2, .2, .2, .1, .1], "d": 1/3,
        "window_end_s": 1.0, "input_cutoff_s": 1.0, "decision_s": 1.06,
        "requested_cutoff_s": 1.05, "adapter_version": "test-input",
        "timing": "causal_on_demand_shadow", "clock_domain": "run_relative_common_monotonic",
        "transfer_accuracy_validated": False,
    }


def snapshot(resource="endpoint_job", kind="e"):
    return {
        "end_s": 1.05,
        "config": {"endpoint_version": 0, "binding_version": "binding-v0",
                   "schemas": {resource: {"dependencies": [kind], "gateway_available": False}}},
        "events": [{"event_id": "http-1", "source": "http", "occurred_s": .9,
                    "received_s": .91, "target": "endpoint-0", "path": "/work/"+resource,
                    "method": "POST", "status": 200, "bytes": 20, "latency_ms": 1.0,
                    "resource_id": resource, "endpoint_version": 0,
                    "binding_version": "binding-v0", "access_path": "direct"}],
    }


class StateContractTests(unittest.TestCase):
    def gate(self, state=None, now=1.1, cutoff=1.05):
        return check_state(state if state is not None else state_contract(estimate()), now, cutoff)

    def test_all_six_known_classes_receive_identical_gate_treatment(self):
        for q in range(6):
            with self.subTest(q=q):
                result = self.gate(state_contract(estimate(q)))
                self.assertTrue(result["admissible"])
                self.assertFalse(result["transfer_accuracy_validated"])
                self.assertFalse(result["phase_conditioned_hypotheses"])

    def test_missing_state_fails_closed(self):
        self.assertIn("state_missing", check_state(None, 1.1, 1.05)["rejection_reasons"])

    def test_unknown_state_fails_closed_without_inventing_a_class(self):
        raw = estimate(); raw.update(q_hat=None, unknown=True)
        result = self.gate(state_contract(raw))
        self.assertFalse(result["admissible"])
        self.assertIn("unknown_or_invalid_class", result["rejection_reasons"])
        self.assertIn("estimator_abstained", result["rejection_reasons"])

    def test_stale_state_fails_closed_and_boundary_is_explicit(self):
        self.assertTrue(self.gate(now=1.0+MAX_STATE_AGE_S)["admissible"])
        result = self.gate(now=1.0+MAX_STATE_AGE_S+.001)
        self.assertIn("state_stale", result["rejection_reasons"])

    def test_future_computation_is_rejected(self):
        raw = estimate(); raw["decision_s"] = 1.2
        self.assertIn("state_computed_in_future", self.gate(state_contract(raw))["rejection_reasons"])

    def test_future_window_is_rejected(self):
        raw = estimate(); raw.update(window_end_s=2.0, input_cutoff_s=2.0, requested_cutoff_s=2.05, decision_s=2.06)
        self.assertIn("future_state_window", self.gate(state_contract(raw))["rejection_reasons"])

    def test_later_observation_prefix_is_rejected(self):
        raw = estimate(); raw.update(requested_cutoff_s=1.07, decision_s=1.08)
        self.assertIn("state_uses_later_observation", self.gate(state_contract(raw))["rejection_reasons"])

    def test_estimate_cannot_predate_its_input(self):
        raw = estimate(); raw["decision_s"] = .99
        self.assertIn("state_precedes_available_input", self.gate(state_contract(raw))["rejection_reasons"])

    def test_digest_variant_and_mask_mismatches_are_rejected(self):
        for field, value, reason in [
            ("model_sha256", "0"*64, "model_digest_mismatch"),
            ("method_sha256", "0"*64, "method_digest_mismatch"),
            ("variant", "P1-reaction-aE-only", "unsupported_estimator_variant"),
            ("source_mask", [1, 1, 1], "source_mask_mismatch"),
            ("source_mask", [True, False, False], "source_mask_mismatch"),
        ]:
            with self.subTest(field=field, value=value):
                raw = estimate(); raw[field] = value
                self.assertIn(reason, self.gate(state_contract(raw))["rejection_reasons"])

    def test_no_observations_and_invalid_confidence_fail_closed(self):
        raw = estimate(); raw.update(d=0.0, b=[float("nan")]*6)
        result = self.gate(state_contract(raw))
        self.assertIn("observations_unavailable_or_invalid", result["rejection_reasons"])
        self.assertIn("invalid_confidence_vector", result["rejection_reasons"])

    def test_validation_claim_cannot_be_promoted_by_input(self):
        raw = estimate(); raw["transfer_accuracy_validated"] = True
        state = state_contract(raw)
        self.assertFalse(state["transfer_accuracy_validated"])
        self.assertIn("unsupported_transfer_validation_claim", self.gate(state)["rejection_reasons"])

    def test_private_fields_cannot_enter_state_contract(self):
        raw = estimate(); raw.update(truth=5, actor="secret", agent_cache={"path": "hidden"})
        state = state_contract(raw)
        self.assertNotIn("truth", state)
        self.assertNotIn("actor", state)
        self.assertNotIn("agent_cache", state)


class ControllerTests(unittest.TestCase):
    def decision(self, policy, snap=None, state=None, now=1.1):
        return decide(policy, snapshot() if snap is None else snap, 1.05,
                      state_contract(estimate()) if state is None else state,
                      lambda: now, seed=2026110303)

    def test_static_control_cannot_mutate(self):
        result = self.decision("P0")
        self.assertEqual(result["selected_action"], "a0")
        self.assertFalse(result["state_used_for_admissibility"])

    def test_gated_arms_use_same_state_gate_but_distinct_candidate_implementations(self):
        a = self.decision("PI_gated")
        b = self.decision("Prule_gated")
        self.assertEqual(a["state_gate"], b["state_gate"])
        self.assertEqual(a["selected_action"], "aE")
        self.assertEqual(b["selected_action"], "aE")
        self.assertIn("D", a["pi_candidate"])
        self.assertNotIn("D", a["prule_candidate"])
        self.assertFalse(a["state_used_to_rank_mutations"])

    def test_binding_candidate_remains_aS_without_fabricating_endpoint_reaction(self):
        snap = snapshot("binding_job", "s")
        for policy in ("PI_gated", "Prule_gated"):
            result = self.decision(policy, snap=snap)
            self.assertEqual(result["selected_action"], "aS")
            self.assertEqual(result["state"]["variant"], "P0-matched")

    def test_state_rejection_overrides_both_candidate_actions(self):
        for policy in ("PI_gated", "Prule_gated"):
            for snap in (snapshot(), snapshot("binding_job", "s")):
                result = self.decision(policy, snap=snap, now=1.3)
                self.assertIn(result["candidate_action"], ("aE", "aS"))
                self.assertEqual(result["selected_action"], "a0")
                self.assertEqual(result["reason"], "state_gate_rejected")

    def test_hidden_labels_and_future_events_do_not_affect_selection(self):
        clean = snapshot()
        dirty = copy.deepcopy(clean)
        dirty.update(truth=5, actor="hidden", goals=[1], cache={"next": "aS"})
        dirty["events"][0].update(actor="attacker", truth=5, session_key="private")
        future = copy.deepcopy(dirty["events"][0])
        future.update(received_s=2.0, occurred_s=1.99, resource_id="other", path="/work/other")
        dirty["events"].append(future)
        self.assertEqual(self.decision("PI_gated", clean), self.decision("PI_gated", dirty))
        self.assertEqual(self.decision("Prule_gated", clean), self.decision("Prule_gated", dirty))

    def test_right_boundary_is_excluded_from_current_prefix(self):
        snap = snapshot(); snap["events"][0]["received_s"] = 1.05
        self.assertEqual(public_snapshot(snap, 1.05)["events"], [])

    def test_malformed_public_chronology_raises_before_any_actuation(self):
        snap = snapshot(); snap["events"][0]["occurred_s"] = 2
        with self.assertRaises(ValueError):
            self.decision("PI_gated", snap=snap)


if __name__ == "__main__":
    unittest.main()
