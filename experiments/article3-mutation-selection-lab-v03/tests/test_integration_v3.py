"""lab03 integration contract v3 (draft): adapter, gate, profile, six-state templates and selector.

All numeric limits here are EXPLICITLY MARKED FIXTURE VALUES for software tests
(profile(..., fixture=True, fixture_note=...)). They are not measured latencies,
not a selected tau and not deployment limits. An unconfigured profile withholds
automatic mutation and still yields the full diagnostics.
"""
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

import hypotheses_v3 as h3  # noqa: E402
import integration_v3 as integ  # noqa: E402
from tests.test_hypotheses_v2 import acquire, snap, use  # noqa: E402

CUTOFF, NOW, CLOCK = 1.0, 1.05, "run_relative_common_perf_counter"
FIXTURE = integ.profile(max_state_age_upper_s=2.5, max_evidence_age_upper_s=10.0, tau=0.8, fixture=True,
                        fixture_note="software test fixture values; not measured limits, not a selected tau")
UNCONFIGURED = integ.profile()


def v4_row(distribution, state=None, accepted=None, reasons=()):
    if accepted is None:
        accepted = state is not None
    return {"feature_id": "f1", "entity_key": "e1", "identity": {"entity": "e1"}, "session_key": "s1",
            "distribution": distribution, "candidate_state": max(range(6), key=lambda i: distribution[i]),
            "state": state if accepted else None, "accepted": accepted, "alarm": bool(accepted and state),
            "confidence": max(distribution), "margin": 0.3, "reasons": list(reasons), "model_sha256": "m" * 64,
            "calibration_sha256": "c" * 64, "policy_sha256": "p" * 64, "physical_actor_attribution": "unresolved",
            "automatic_defender_action_authorized": False}


def envelope(**over):
    t = {"source_occurrence_interval": [0.30, 0.31], "source_first_receipt_interval": [0.32, 0.33],
         "proof_complete_interval": [0.40, 0.45], "original_logical_input_cutoff": [0.50, 0.50],
         "state_asof_interval": [0.50, 0.50], "actual_admitted_at_interval": [0.60, 0.62],
         "actual_computed_at_interval": [0.70, 0.72], "controller_received_interval": [0.80, 0.81],
         "controller_decision_interval": [1.00, 1.05]}
    e = {"source_method_and_model_digest": "m" * 64, "calibration_and_policy_digest": "cp" * 32,
         "ontology_version": "lab02.attack-state.v4", "entity_and_target_scope": {"entity": "e1", "targets": None},
         "source_boot_and_producer_epochs": {"boot": "b1", "producer": "p1"}, "reference_clock_domain": CLOCK,
         "source_evidence_ids": ["ev1", "ev2"], "state_distribution": "see v4 row",
         "state_acceptance_and_refusal_reasons": "see v4 row", "source_support_mask": True,
         "OOD_status": {"ood": False, "distance_quantile": 0.4}, "original_timing": t,
         "observable_effects_and_configuration_versions": {"endpoint_version": 1, "binding_version": "b1-fixture"}}
    e.update(over)
    return e


def c2_events():
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("pivot_job", "c1", 0.4)]


def c4_events():
    return [use("collect_job", "u1", 0.2), use("collect_job", "u2", 0.3), acquire("both_job", "c1", 0.4)]


def adapt(row, env, prof=FIXTURE):
    return integ.adapt_v4(row, env, now_s=NOW, observation_cutoff_s=CUTOFF, controller_clock_domain=CLOCK, profile=prof)


def decide(events, record, policy="PI_six", seed=0):
    return integ.decide(policy, snap(events), CUTOFF, record, lambda: NOW, seed)


P_Q4 = [0.02, 0.03, 0.05, 0.10, 0.75, 0.05]
P_Q3 = [0.02, 0.03, 0.05, 0.75, 0.10, 0.05]


class ProfileTests(unittest.TestCase):
    def test_unconfigured_profile_withholds_mutation_but_keeps_diagnostics(self):
        self.assertEqual(UNCONFIGURED["status"], "unconfigured")
        self.assertEqual(UNCONFIGURED["missing"], ["max_state_age_upper_s", "max_evidence_age_upper_s", "tau"])
        self.assertFalse(UNCONFIGURED["automatic_mutation_allowed"])
        rec = adapt(v4_row(P_Q3, state=3), envelope(), UNCONFIGURED)  # q3: the unused acquisition of R2 -> aE
        self.assertEqual(rec["gate"]["reasons"], ["profile_unconfigured"])
        self.assertTrue(rec["gate"]["diagnostic_only"])
        self.assertAlmostEqual(rec["state_age_upper_s"], 0.55)
        self.assertAlmostEqual(rec["evidence_age_upper_s"], 0.75)
        self.assertEqual(rec["candidate_reason"], "tau_unconfigured")
        out = decide(c2_events(), rec)
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "profile_unconfigured"))
        self.assertEqual(out["phase_set_rule"]["diagnostic_action"], "aE")  # what the rule would have done

    def test_fixture_values_must_be_marked_and_no_hidden_defaults_exist(self):
        with self.assertRaises(ValueError):
            integ.profile(tau=0.8, fixture=True)  # unmarked fixture
        with self.assertRaises(ValueError):
            integ.profile(tau=0.8)  # a chosen value without provenance
        self.assertIsNone(integ.profile()["tau"])
        self.assertIn("different procedures", "age limits and tau are chosen by different procedures")
        self.assertNotEqual(FIXTURE["selection_procedures"]["age_limits"], FIXTURE["selection_procedures"]["tau"])


class AdapterGateTests(unittest.TestCase):
    def test_accepted_point_state_is_admitted(self):
        rec = adapt(v4_row(P_Q4, state=4), envelope())
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual((rec["states"], rec["states_origin"]), (["q4"], "accepted_point_state"))
        self.assertEqual(rec["candidate_states"], ["q3", "q4"])  # the mass set under the fixture tau is diagnostics here
        self.assertEqual(rec["gate"]["point_only_refusals"], [])
        self.assertFalse(rec["automatic_defender_action_authorized"])

    def test_point_refusal_keeps_calibrated_set_under_tau(self):
        p = [0.05, 0.05, 0.05, 0.40, 0.40, 0.05]
        rec = adapt(v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"]), envelope())
        self.assertTrue(rec["gate"]["admissible"])
        self.assertEqual(rec["gate"]["point_only_refusals"], ["margin_below_POLICY_threshold"])
        self.assertEqual((rec["states"], rec["states_origin"]), (["q3", "q4"], "calibrated_mass_set_under_point_refusal"))

    def test_hard_refusals_cannot_be_rehabilitated_by_a_set(self):
        p = [0.05, 0.05, 0.05, 0.40, 0.40, 0.05]
        for env, token in ((envelope(OOD_status={"ood": True}), "ood_or_unknown_support"),
                           (envelope(source_support_mask=False), "source_support_unavailable"),
                           (envelope(reference_clock_domain="other-clock"), "clock_domain_mismatch"),
                           (envelope(ontology_version="lab02.attack-state.v3"), "ontology_version_mismatch"),
                           (envelope(private_actor="alice"), "forbidden_field_present:private_actor")):
            rec = adapt(v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"]), env)
            self.assertFalse(rec["gate"]["admissible"], token)
            self.assertIn(token, rec["gate"]["hard_refusals"], token)
            self.assertIsNone(rec["states"])
            self.assertEqual(decide(c2_events(), rec)["reason"], "state_gate_rejected")
        rec = adapt(v4_row(p, accepted=False, reasons=["POLICY_rule_unavailable"]), envelope())
        self.assertIn("v4_refusal:POLICY_rule_unavailable", rec["gate"]["hard_refusals"])

    def test_timing_fields_are_required_and_ages_are_separate(self):
        env = envelope()
        del env["original_timing"]["proof_complete_interval"]
        rec = adapt(v4_row(P_Q4, state=4), env)
        self.assertTrue(any(r.startswith("missing_or_invalid_timing:proof_complete_interval") for r in rec["gate"]["hard_refusals"]))
        env = envelope()
        env["original_timing"]["state_asof_interval"] = [0.5, 0.5]
        env["original_timing"]["controller_decision_interval"] = [3.2, 3.3]  # state age 2.8 > 2.5 fixture, evidence age 3.0 < 10
        rec = adapt(v4_row(P_Q4, state=4), env)
        self.assertIn("state_stale", rec["gate"]["hard_refusals"])
        self.assertNotIn("evidence_stale", rec["gate"]["hard_refusals"])
        env = envelope()
        env["original_timing"]["source_occurrence_interval"] = [0.0, 0.0]
        env["original_timing"]["state_asof_interval"] = [11.0, 11.0]
        for k in ("actual_admitted_at_interval", "actual_computed_at_interval", "controller_received_interval"):
            env["original_timing"][k] = [11.0, 11.0]
        env["original_timing"]["controller_decision_interval"] = [11.2, 11.3]  # evidence age 11.3 > 10 fixture
        rec = adapt(v4_row(P_Q4, state=4), env)
        self.assertIn("evidence_stale", rec["gate"]["hard_refusals"])

    def test_record_has_no_true_phase_field(self):
        rec = adapt(v4_row(P_Q4, state=4), envelope())
        self.assertNotIn("true_phase_included", rec)  # set errors are established by independent evaluation only


class CandidateSetTests(unittest.TestCase):
    def test_smallest_ranked_set_with_boundary_ties(self):
        self.assertEqual(integ.candidate_set([0.05, 0.05, 0.05, 0.40, 0.40, 0.05], 0.8), ["q3", "q4"])
        self.assertEqual(integ.candidate_set([0.5, 0.2, 0.1, 0.1, 0.05, 0.05], 0.8), ["q0", "q1", "q2", "q3"])
        self.assertEqual(integ.candidate_set([0.9, 0.02, 0.02, 0.02, 0.02, 0.02], 0.8), ["q0"])
        self.assertEqual(integ.candidate_set(P_Q4, 0.8), ["q3", "q4"])
        with self.assertRaises(ValueError):
            integ.candidate_set([0.5, 0.5], 0.8)


class SixStateSelectorTests(unittest.TestCase):
    def rec(self, states, targets=None):
        p = [0.0] * 6
        for s in states:
            p[int(s[1])] = 1.0 / len(states)
        if len(states) == 1:
            row = v4_row(p, state=int(states[0][1]))
        else:
            row = v4_row(p, accepted=False, reasons=["margin_below_POLICY_threshold"])
        prof = integ.profile(max_state_age_upper_s=2.5, max_evidence_age_upper_s=10.0, tau=0.99, fixture=True,
                             fixture_note="software test fixture values")
        return adapt(row, envelope(entity_and_target_scope={"entity": "e1", "targets": targets}), prof)

    def test_q0_in_the_admitted_set_vetoes_an_otherwise_actionable_decision(self):
        out = decide(c2_events(), self.rec(["q0", "q3"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "benign_phase_possible"))
        rule = out["phase_set_rule"]
        self.assertTrue(rule["q0_veto"] and rule["information_basis_present"])
        self.assertEqual(rule["information_rule_action"], "aE")  # withheld action = cost of the veto
        self.assertEqual(decide(c2_events(), self.rec(["q0"]))["reason"], "benign_phase")

    def test_six_state_templates_by_state(self):
        # q1 / q2: acquisitions -> aE on C2 (R2 acquired, unused)
        for s in ("q1", "q2", "q3"):
            self.assertEqual(decide(c2_events(), self.rec([s]))["selected_action"], "aE", s)
        # q5: uses only -> aS on C2 (R1 used)
        out = decide(c2_events(), self.rec(["q5"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("aS", "information_preference"))
        # q4 without scope: uses and the unused acquisition -> incomparable -> a0, no reserve in v3
        out = decide(c2_events(), self.rec(["q4"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "incomparable_no_reserve"))
        # q4 with the lateral target in scope: only R2 hypotheses are active -> aE
        out = decide(c2_events(), self.rec(["q4"], targets=["pivot_job"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("aE", "information_preference"))
        self.assertTrue(out["phase_set_rule"]["scope_applied"])

    def test_multistate_without_basis_is_a0_and_tie_uses_the_frozen_tiebreaker(self):
        out = decide(c2_events(), self.rec(["q4", "q5"]))
        self.assertEqual((out["selected_action"], out["reason"]), ("a0", "no_justified_choice_multiphase"))
        seen = set()
        for seed in range(8):
            out = decide(c4_events(), self.rec(["q1", "q2"]), seed=seed)
            self.assertEqual(out["reason"], "information_tie")
            self.assertFalse(out["phase_set_rule"]["unique_information_preference"])
            self.assertTrue(out["phase_set_rule"]["information_basis_present"])
            seen.add(out["selected_action"])
        self.assertEqual(seen, {"aE", "aS"})

    def test_unknown_state_set_activates_everything(self):
        out = h3.choose_action(snap(c2_events()), CUTOFF, states=None)
        self.assertEqual(out["reason"], "incomparable")
        self.assertIsNone(out["states"])
        self.assertFalse(out["effects_used"])

    def test_templates_are_declared_untuned_and_r04_rule_is_unchanged(self):
        self.assertEqual(h3.TEMPLATE_STATUS, "declared_untuned_before_integration_series")
        from hypotheses_v2 import choose_action as old
        self.assertEqual(old(snap(c2_events()), CUTOFF, phases=["q4"])["selected_action"], "aE")


if __name__ == "__main__":
    unittest.main()
