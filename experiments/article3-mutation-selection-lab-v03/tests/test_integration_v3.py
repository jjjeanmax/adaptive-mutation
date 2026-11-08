"""lab03 integration contract v3 (draft 2): adapter, gate, profile, registry, bridge, binding, selector.

All numeric limits here are EXPLICITLY MARKED FIXTURE VALUES for software tests
(profile(..., fixture=True, fixture_note=...)). They are not measured latencies,
not a selected tau and not deployment limits. An unconfigured profile withholds
automatic mutation and still yields the full diagnostics.
"""
import math
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hypotheses_v3 as h3  # noqa: E402
import integration_v3 as integ  # noqa: E402
import native_bridge_v3 as nb  # noqa: E402
from tests.test_hypotheses_v2 import acquire, snap, use  # noqa: E402

CUTOFF, RECEIVED, NOW, CLOCK = 1.0, 1.02, 1.05, "run_relative_common_perf_counter"
FIXTURE = integ.profile(max_state_age_upper_s=2.5, max_evidence_age_upper_s=10.0, tau=0.8, fixture=True,
                        fixture_note="software test fixture values; not measured limits, not a selected tau")
WIDE = integ.profile(max_state_age_upper_s=2.5, max_evidence_age_upper_s=10.0, tau=0.99, fixture=True,
                     fixture_note="software test fixture values; tau 0.99 to force two-state sets")
UNCONFIGURED = integ.profile()
REG = nb.registry("reg-test-1",
                  scopes={"scope-R1": ["collect_job"], "scope-R2": ["pivot_job"], "scope-both": ["collect_job", "pivot_job", "both_job"]},
                  bridges=[{"native_kind": "inventory", "target_scope_id": "scope-R2", "resource_id": "pivot_job",
                            "evidence": "acquire", "dependencies": ["e"], "version_source": "event_observed_versions"},
                           {"native_kind": "collection", "target_scope_id": "scope-R1", "resource_id": "collect_job",
                            "evidence": "use", "dependencies": ["s"], "version_source": "event_observed_versions"}])
P_Q4 = [0.02, 0.03, 0.05, 0.10, 0.75, 0.05]
P_Q3 = [0.02, 0.03, 0.05, 0.75, 0.10, 0.05]
M, C, P = "m" * 64, "c" * 64, "p" * 64


def v4_row(distribution, state=None, accepted=None, reasons=(), scope_id="scope-both"):
    if accepted is None:
        accepted = state is not None
    return {"feature_id": "f1", "entity_key": "e1", "session_key": "s1",
            "identity": {"public_entity_id": "e1", "server_session_id": "s1", "target_scope_id": scope_id},
            "distribution": list(distribution), "candidate_state": max(range(6), key=lambda i: distribution[i]),
            "state": state if accepted else None, "accepted": accepted, "alarm": bool(accepted and state),
            "confidence": max(distribution), "margin": 0.3, "reasons": list(reasons), "model_sha256": M,
            "calibration_sha256": C, "policy_sha256": P, "physical_actor_attribution": "unresolved",
            "automatic_defender_action_authorized": False}


def envelope(row, **over):
    t = {"source_occurrence_interval": [0.30, 0.31], "source_first_receipt_interval": [0.32, 0.33],
         "proof_complete_interval": [0.40, 0.45], "original_logical_input_cutoff": [0.50, 0.50],
         "state_asof_interval": [0.50, 0.50], "actual_admitted_at_interval": [0.60, 0.62],
         "actual_computed_at_interval": [0.70, 0.72]}
    e = {"source_method_and_model_digest": M, "calibration_and_policy_digest": {"calibration": C, "policy": P},
         "ontology_version": "lab02.attack-state.v4",
         "entity_and_target_scope": {"public_entity_id": "e1", "server_session_id": row["identity"].get("server_session_id"),
                                    "target_scope_id": row["identity"]["target_scope_id"],
                                    "resources": list(REG["scopes"].get(row["identity"]["target_scope_id"], [])),
                                    "registry_version": REG["version"]},
         "source_boot_and_producer_epochs": {"boot": "b1", "producer": "p1"}, "reference_clock_domain": CLOCK,
         "source_evidence_ids": ["ev1", "ev2"], "state_distribution": list(row["distribution"]),
         "state_acceptance_and_refusal_reasons": {"accepted": row["accepted"], "reasons": list(row["reasons"])},
         "source_support_mask": True, "state_support": {s: True for s in integ.STATES},
         "OOD_status": {"ood": False, "distance_quantile": 0.4}, "original_timing": t, "inference_mode": "live",
         "prediction_binding": {k: row[k] for k in ("feature_id", "entity_key", "session_key", "distribution",
                                                    "model_sha256", "calibration_sha256", "policy_sha256")},
         "observable_effects_and_configuration_versions": {"endpoint_version": 1, "binding_version": "b1-fixture"}}
    e.update(over)
    return e


def c2_events(sid="s1", acq_sid=None):
    return [use("collect_job", "u1", 0.2, session_key=sid), use("collect_job", "u2", 0.3, session_key=sid),
            acquire("pivot_job", "c1", 0.4, session_key=acq_sid or sid)]


def c4_events(sid="s1"):
    return [use("collect_job", "u1", 0.2, session_key=sid), use("collect_job", "u2", 0.3, session_key=sid),
            acquire("both_job", "c1", 0.4, session_key=sid)]


def adapt(row, env=None, prof=FIXTURE, received=RECEIVED):
    return integ.adapt_v4(row, env if env is not None else envelope(row), received_s=received, observation_cutoff_s=CUTOFF,
                          controller_clock_domain=CLOCK, profile=prof, registry=REG)


def decide(policy, events, record, prof=FIXTURE, seed=0, now=NOW):
    return integ.decide(policy, snap(events), CUTOFF, record, lambda: now, seed, profile=prof)


class ProfileTests(unittest.TestCase):
    def test_unconfigured_profile_withholds_mutation_but_keeps_diagnostics(self):
        self.assertEqual(UNCONFIGURED["missing"], ["max_state_age_upper_s", "max_evidence_age_upper_s", "tau"])
        self.assertFalse(UNCONFIGURED["automatic_mutation_allowed"])
        rec = adapt(v4_row(P_Q3, state=3), prof=UNCONFIGURED)
        self.assertEqual(rec["gate"]["blocking"], ["profile_unconfigured"])
        self.assertTrue(rec["gate"]["diagnostic_only"])
        self.assertAlmostEqual(rec["state_age_at_receipt_s"], 0.52)
        self.assertEqual(rec["candidate_reason"], "tau_unconfigured")
        out = decide("PI_six_point", c2_events(), rec, prof=UNCONFIGURED)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "profile_unconfigured"))
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "aE")  # q3: the unused acquisition of R2

    def test_fixture_values_must_be_marked_and_no_hidden_defaults_exist(self):
        with self.assertRaises(ValueError):
            integ.profile(tau=0.8, fixture=True)
        with self.assertRaises(ValueError):
            integ.profile(tau=0.8)
        self.assertIsNone(integ.profile()["tau"])
        self.assertNotEqual(FIXTURE["selection_procedures"]["age_limits"], FIXTURE["selection_procedures"]["tau"])


class AdapterGateTests(unittest.TestCase):
    def test_accepted_point_state_is_admitted_and_consumer_adds_receipt(self):
        rec = adapt(v4_row(P_Q4, state=4))
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual(rec["timing"]["controller_received_interval"], [RECEIVED, RECEIVED])
        self.assertNotIn("controller_decision_interval", rec["timing"])
        self.assertEqual((rec["point_state"], rec["candidate_states"]), ("q4", ["q3", "q4"]))
        self.assertEqual(rec["entity_scope"]["targets"], ["collect_job", "pivot_job", "both_job"])

    def test_producer_must_not_invent_consumer_times(self):
        row = v4_row(P_Q4, state=4)
        env = envelope(row)
        env["original_timing"]["controller_decision_interval"] = [1.0, 1.0]
        rec = adapt(row, env)
        self.assertIn("producer_invented_consumer_time:controller_decision_interval", rec["gate"]["hard_refusals"])

    def test_point_refusal_keeps_calibrated_set_under_tau(self):
        p = [0.05, 0.05, 0.05, 0.40, 0.40, 0.05]
        rec = adapt(v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"]))
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual(rec["gate"]["point_only_refusals"], ["margin_below_POLICY_threshold"])
        self.assertEqual((rec["candidate_states"], rec["set_usable"]), (["q3", "q4"], True))

    def test_hard_refusals_cannot_be_rehabilitated_by_a_set(self):
        p = [0.05, 0.05, 0.05, 0.40, 0.40, 0.05]
        row = v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"])
        for over, token in (({"OOD_status": {"ood": True}}, "ood_or_unknown_support"),
                            ({"source_support_mask": False}, "source_support_unavailable"),
                            ({"reference_clock_domain": "other-clock"}, "clock_domain_mismatch"),
                            ({"ontology_version": "lab02.attack-state.v3"}, "ontology_version_mismatch"),
                            ({"private_actor": "alice"}, "forbidden_field_present:private_actor"),
                            ({"inference_mode": "unknown"}, "inference_mode_unknown")):
            rec = adapt(row, envelope(row, **over))
            self.assertFalse(rec["gate"]["admissible"], token)
            self.assertIn(token, rec["gate"]["hard_refusals"], token)
            self.assertEqual(decide("PI_six_hybrid", c2_events(), rec)["reason"], "state_gate_rejected")
        rec = adapt(v4_row(p, accepted=False, reasons=["POLICY_rule_unavailable"]))
        self.assertIn("v4_refusal:POLICY_rule_unavailable", rec["gate"]["hard_refusals"])
        self.assertFalse(rec["set_usable"])

    def test_retrospective_replay_is_diagnostic_only(self):
        row = v4_row(P_Q4, state=4)
        rec = adapt(row, envelope(row, inference_mode="retrospective_replay"))
        self.assertEqual(rec["gate"]["blocking"], ["not_live_inference"])
        self.assertTrue(rec["gate"]["diagnostic_only"])
        self.assertEqual(decide("PI_six_point", c2_events(), rec)["reason"], "state_gate_rejected")

    def test_binding_digests_and_distribution_checks(self):
        row = v4_row(P_Q4, state=4)
        env = envelope(row)
        env["prediction_binding"]["model_sha256"] = "x" * 64
        self.assertIn("envelope_prediction_mismatch:model_sha256", adapt(row, env)["gate"]["hard_refusals"])
        env = envelope(row, calibration_and_policy_digest={"calibration": C, "policy": "y" * 64})
        self.assertIn("calibration_policy_digest_mismatch", adapt(row, env)["gate"]["hard_refusals"])
        for bad in ([0.5, 0.5, 0.0, 0.0, 0.0, 0.1], [True, 0, 0, 0, 0, 0], [float("nan"), 1, 0, 0, 0, 0], [1.0, 0, 0, 0, 0]):
            row = v4_row(bad if len(bad) == 6 else bad + [0], state=0, accepted=True)
            row["distribution"] = bad
            env = envelope(row)
            rec = adapt(row, env)
            self.assertIn("distribution_invalid", rec["gate"]["hard_refusals"], bad)

    def test_support_is_required_per_set_state(self):
        p = [0.05, 0.05, 0.05, 0.40, 0.40, 0.05]
        row = v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"])
        env = envelope(row)
        env["state_support"]["q4"] = False
        rec = adapt(row, env)
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual((rec["set_usable"], rec["candidate_reason"]), (False, "set_support_unavailable:q4"))
        out = decide("PI_six_set", c2_events(), rec)
        self.assertEqual(out["reason"], "state_gate_rejected")
        self.assertIn("set_unavailable:set_support_unavailable:q4", out["state_gate"]["blocking"])
        row = v4_row(P_Q4, state=4)
        env = envelope(row)
        env["state_support"]["q4"] = False
        self.assertIn("point_state_support_unavailable", adapt(row, env)["gate"]["hard_refusals"])
        env = envelope(row)
        del env["state_support"]
        self.assertIn("state_support_missing", adapt(row, env)["gate"]["hard_refusals"])

    def test_scope_is_resolved_through_the_registry(self):
        rec = adapt(v4_row(P_Q3, state=3, scope_id="scope-unknown"))
        self.assertEqual(rec["gate"]["blocking"], ["scope_unresolved"])
        self.assertFalse(rec["entity_scope"]["resolved"])
        out = decide("PI_six_point", c2_events(), rec)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "state_gate_rejected"))
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "aE")  # diagnostics only

    def test_record_has_no_true_phase_field(self):
        self.assertNotIn("true_phase_included", adapt(v4_row(P_Q4, state=4)))


class DecisionTimeTests(unittest.TestCase):
    def test_ages_are_rechecked_at_the_actual_decision(self):
        rec = adapt(v4_row(P_Q3, state=3))
        self.assertTrue(rec["gate"]["admissible"])
        out = decide("PI_six_point", c2_events(), rec, now=NOW)
        self.assertEqual(out["selected_action"], "aE")
        self.assertEqual(out["timing"]["controller_decision_interval"], [NOW, NOW])
        late = decide("PI_six_point", c2_events(), rec, now=4.0)  # queued record: state age 3.5 > 2.5 fixture
        self.assertEqual((late["selected_action"], late["reason"]), ("a0", "state_gate_rejected"))
        self.assertIn("state_stale_at_decision", late["state_gate"]["blocking"])
        self.assertAlmostEqual(late["phase_set_rule"]["state_age_at_decision_s"], 3.5)


class ConsumerBoundaryRegressionTests(unittest.TestCase):
    BAD_TIMES = (float("nan"), float("inf"), float("-inf"), -0.01, True, False, None, "1.0")

    def test_invalid_consumer_receipt_or_cutoff_never_produces_an_admitted_record(self):
        row = v4_row(P_Q3, state=3)
        self.assertTrue(adapt(row)["gate"]["admissible"])
        for field in ("received_s", "observation_cutoff_s"):
            for value in self.BAD_TIMES:
                with self.subTest(field=field, value=value):
                    kwargs = {"received_s": RECEIVED, "observation_cutoff_s": CUTOFF}
                    kwargs[field] = value
                    with self.assertRaises(ValueError):
                        integ.adapt_v4(row, envelope(row), controller_clock_domain=CLOCK,
                                       profile=FIXTURE, registry=REG, **kwargs)

    def test_invalid_decision_clock_or_cutoff_never_produces_an_action(self):
        record = adapt(v4_row(P_Q3, state=3))
        self.assertEqual(decide("PI_six_point", c2_events(), record)["selected_action"], "aE")
        for value in self.BAD_TIMES:
            with self.subTest(field="clock", value=value):
                with self.assertRaises(ValueError):
                    decide("PI_six_point", c2_events(), record, now=value)
            with self.subTest(field="observation_cutoff_s", value=value):
                with self.assertRaises(ValueError):
                    integ.decide("PI_six_point", snap(c2_events()), value, record,
                                 lambda: NOW, 0, profile=FIXTURE)

    def test_accepted_class_requires_an_integer_code_and_cannot_be_healed_by_a_set(self):
        for state in (True, False, 3.0, "3", None, -1, 6):
            with self.subTest(state=state):
                row = v4_row(P_Q3, state=state, accepted=True)
                # v4_row is a fixture builder; preserve the malformed wire value explicitly.
                row["state"] = state
                record = adapt(row)
                self.assertFalse(record["accepted"])
                self.assertIsNone(record["point_state"])
                self.assertIn("point_state_invalid", record["gate"]["hard_refusals"])
                for policy in ("PI_six_point", "PI_six_hybrid", "PI_six_set"):
                    out = decide(policy, c2_events(), record)
                    self.assertEqual((out["selected_action"], out["reason"]), ("a0", "state_gate_rejected"))

    def test_a_point_refusal_does_not_rehabilitate_a_malformed_class_code(self):
        valid = adapt(v4_row(P_Q3, accepted=False, reasons=["margin_below_POLICY_threshold"]))
        self.assertTrue(valid["gate"]["admissible"])
        self.assertTrue(valid["set_usable"])
        for state in (True, False, 3.0, "3", -1, 6):
            with self.subTest(state=state):
                row = v4_row(P_Q3, accepted=False, reasons=["margin_below_POLICY_threshold"])
                row["state"] = state
                record = adapt(row)
                self.assertIn("point_state_invalid", record["gate"]["hard_refusals"])
                for policy in ("PI_six_hybrid", "PI_six_set"):
                    out = decide(policy, c2_events(), record)
                    self.assertEqual((out["selected_action"], out["reason"]), ("a0", "state_gate_rejected"))

    def test_acceptance_flag_is_a_boolean_not_a_numeric_or_truthy_substitute(self):
        for accepted in (1, 0, None, "true", [], {}):
            with self.subTest(accepted=accepted):
                row = v4_row(P_Q3, state=3)
                row["accepted"] = accepted
                record = adapt(row)
                self.assertFalse(record["accepted"])
                self.assertIn("state_acceptance_invalid", record["gate"]["hard_refusals"])
                for policy in ("PI_six_point", "PI_six_hybrid", "PI_six_set"):
                    out = decide(policy, c2_events(), record)
                    self.assertEqual((out["selected_action"], out["reason"]), ("a0", "state_gate_rejected"))

    def test_missing_empty_or_malformed_producer_resources_never_expand_the_scope(self):
        row = v4_row(P_Q3, state=3)
        valid = adapt(row)
        self.assertEqual(decide("PI_six_point", c2_events(), valid)["selected_action"], "aE")
        for resources in (None, [], "pivot_job", ["pivot_job", None], ["pivot_job", True], [""], [" "]):
            with self.subTest(resources=resources):
                env = envelope(row)
                env["entity_and_target_scope"]["resources"] = resources
                record = adapt(row, env)
                self.assertIsNone(record["entity_scope"]["targets"])
                self.assertIn("scope_unresolved", record["gate"]["blocking"])
                self.assertEqual(decide("PI_six_point", c2_events(), record)["selected_action"], "a0")
        env = envelope(row)
        del env["entity_and_target_scope"]["resources"]
        self.assertIn("scope_unresolved", adapt(row, env)["gate"]["blocking"])


class EntityBindingTests(unittest.TestCase):
    def test_another_sessions_acquisition_does_not_mask_this_entity(self):
        rec = adapt(v4_row(P_Q3, state=3))
        out = decide("PI_six_point", c2_events(acq_sid="s2"), rec)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "no_active_hypothesis_no_reserve"))
        self.assertEqual(out["phase_set_rule"]["entity_binding"]["foreign"], 1)
        self.assertEqual(out["phase_set_rule"]["broad_mixed_flow_diagnostic"]["action"], "aE")
        env = envelope(v4_row(P_Q3, state=3), admitted_bridge_keys=["s2"])
        rec2 = adapt(v4_row(P_Q3, state=3), env)
        self.assertEqual(decide("PI_six_point", c2_events(acq_sid="s2"), rec2)["selected_action"], "aE")

    def test_unbound_snapshot_is_not_admitted(self):
        rec = adapt(v4_row(P_Q3, state=3))
        events = [use("collect_job", "u1", 0.2), acquire("pivot_job", "c1", 0.4)]  # no session keys at all
        out = decide("PI_six_point", events, rec)
        self.assertEqual(out["reason"], "state_gate_rejected")
        self.assertIn("entity_binding_unavailable", out["state_gate"]["blocking"])


class PointHybridSetTests(unittest.TestCase):
    def test_three_state_sources_are_distinct(self):
        rec = adapt(v4_row(P_Q3, state=3))  # point q3 accepted; set under tau 0.8 = {q3, q4}
        point = decide("PI_six_point", c2_events(), rec)
        hybrid = decide("PI_six_hybrid", c2_events(), rec)
        whole = decide("PI_six_set", c2_events(), rec)
        self.assertEqual((point["selected_action"], point["phase_set_rule"]["states_origin"]), ("aE", "accepted_point_state"))
        self.assertEqual((hybrid["selected_action"], hybrid["phase_set_rule"]["states_origin"]), ("aE", "accepted_point_state"))
        self.assertEqual((whole["selected_action"], whole["reason"]), ("a0", "no_justified_choice_multiphase"))
        self.assertEqual(whole["phase_set_rule"]["states_origin"], "cumulative_mass_set")
        rec = adapt(v4_row(P_Q3, accepted=False, reasons=["margin_below_POLICY_threshold"]))
        point = decide("PI_six_point", c2_events(), rec)
        self.assertIn("point_state_unavailable", point["state_gate"]["blocking"])
        hybrid = decide("PI_six_hybrid", c2_events(), rec)
        self.assertEqual(hybrid["phase_set_rule"]["states_origin"], "cumulative_mass_set_after_point_refusal")
        self.assertEqual(hybrid["reason"], "no_justified_choice_multiphase")

    def test_phase_independent_control_shares_binding_and_scope(self):
        rec = adapt(v4_row(P_Q3, state=3))
        obs = decide("PI_six_obs", c2_events(), rec)
        self.assertEqual((obs["selected_action"], obs["reason"]), ("a0", "incomparable_no_reserve"))
        self.assertIsNone(obs["phase_set_rule"]["states_used"])
        rec = adapt(v4_row(P_Q3, state=3, scope_id="scope-R2"))
        self.assertEqual(decide("PI_six_obs", c2_events(), rec)["selected_action"], "aE")
        self.assertEqual(decide("P0", c2_events(), rec)["reason"], "static_control")


class SixStateSelectorTests(unittest.TestCase):
    def rec_set(self, states, scope_id="scope-both"):
        p = [0.0] * 6
        for s in states:
            p[int(s[1])] = 1.0 / len(states)
        return adapt(v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"], scope_id=scope_id), prof=WIDE)

    def test_q0_in_the_admitted_set_vetoes_an_otherwise_actionable_decision(self):
        out = decide("PI_six_set", c2_events(), self.rec_set(["q0", "q3"]), prof=WIDE)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "benign_phase_possible"))
        rule = out["phase_set_rule"]
        self.assertTrue(rule["q0_veto"] and rule["information_basis_present"])
        self.assertEqual(rule["information_rule_action"], "aE")  # the withheld action: cost of the veto
        self.assertEqual(decide("PI_six_point", c2_events(), adapt(v4_row([1, 0, 0, 0, 0, 0], state=0)))["reason"], "benign_phase")

    def test_six_state_templates_by_state_and_scope(self):
        for s in (1, 2, 3):
            self.assertEqual(decide("PI_six_point", c2_events(), adapt(v4_row([0] * s + [1] + [0] * (5 - s), state=s)))["selected_action"], "aE", s)
        out = decide("PI_six_point", c2_events(), adapt(v4_row([0, 0, 0, 0, 0, 1], state=5)))
        self.assertEqual((out["selected_action"], out["reason"]), ("aS", "information_preference"))
        out = decide("PI_six_point", c2_events(), adapt(v4_row([0, 0, 0, 0, 1, 0], state=4)))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "incomparable_no_reserve"))
        out = decide("PI_six_point", c2_events(), adapt(v4_row([0, 0, 0, 0, 1, 0], state=4, scope_id="scope-R2")))
        self.assertEqual((out["selected_action"], out["reason"]), ("aE", "information_preference"))
        self.assertTrue(out["phase_set_rule"]["scope_applied"])

    def test_tie_uses_the_frozen_tiebreaker_and_is_reproducible(self):
        seen = set()
        for seed in range(8):
            out = decide("PI_six_set", c4_events(), self.rec_set(["q1", "q2"]), prof=WIDE, seed=seed)
            self.assertEqual(out["reason"], "information_tie")
            self.assertFalse(out["phase_set_rule"]["unique_information_preference"])
            self.assertEqual(decide("PI_six_set", c4_events(), self.rec_set(["q1", "q2"]), prof=WIDE, seed=seed)["selected_action"],
                             out["selected_action"])
            seen.add(out["selected_action"])
        self.assertEqual(seen, {"aE", "aS"})

    def test_templates_are_declared_untuned_and_r04_rule_is_unchanged(self):
        self.assertEqual(h3.TEMPLATE_STATUS, "declared_untuned_before_integration_series")
        from hypotheses_v2 import choose_action as old
        self.assertEqual(old(snap(c2_events()), CUTOFF, phases=["q4"])["selected_action"], "aE")


class NativeBridgeTests(unittest.TestCase):
    def native(self, kind, scope_id, versions, status="ok", eid="n1"):
        return {"event_id": eid, "kind": kind, "target_scope_id": scope_id, "session_key": "s1", "received_s": 0.4,
                "occurred_s": 0.39, "status": status, "observed_versions": versions}

    def test_registered_inventory_becomes_an_acquisition_hypothesis(self):
        out = nb.bridge_native([self.native("inventory", "scope-R2", {"endpoint_version": 1})], REG, CUTOFF)
        self.assertEqual(len(out["events"]), 1)
        ev = out["events"][0]
        self.assertEqual((ev["source"], ev["access_path"], ev["resource_id"], ev["advertised"]["endpoint_version"]),
                         ("native_bridge", "catalog", "pivot_job", 1))
        events = [use("collect_job", "u1", 0.2, session_key="s1"), use("collect_job", "u2", 0.3, session_key="s1")] + out["events"]
        rec = adapt(v4_row(P_Q3, state=3))
        self.assertEqual(decide("PI_six_point", events, rec)["selected_action"], "aE")
        self.assertEqual(h3.choose_action(snap(events), CUTOFF, states=["q3"])["selected_action"], "aE")

    def test_unmapped_native_evidence_never_enters_hypotheses(self):
        out = nb.bridge_native([self.native("child_open", "scope-R2", {"endpoint_version": 1}, eid="n2"),
                                self.native("inventory", "scope-R2", {}, eid="n3"),
                                self.native("inventory", "scope-R2", {"endpoint_version": 1}, status="failed", eid="n4"),
                                self.native("inventory", "scope-R9", {"endpoint_version": 1}, eid="n5")], REG, CUTOFF)
        self.assertEqual(out["events"], [])
        self.assertEqual([u["reason"].split(":")[0] for u in out["unresolved"]],
                         ["no_bridge_entry", "version_unavailable", "native_operation_not_successful", "no_bridge_entry"])

    def test_registry_is_explicit_and_validated(self):
        with self.assertRaises(ValueError):
            nb.registry("r", {"a": ["x"]}, [{"native_kind": "inventory", "target_scope_id": "a", "resource_id": "x",
                                             "evidence": "acquire", "dependencies": ["e"], "version_source": "configuration"}])
        self.assertIsNone(nb.scope_targets(REG, "scope-R9"))
        self.assertIsNone(nb.scope_targets(REG, None))


if __name__ == "__main__":
    unittest.main()
