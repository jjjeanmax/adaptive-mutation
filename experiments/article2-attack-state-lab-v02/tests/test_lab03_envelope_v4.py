"""Signed source fixtures + caller-pinned prediction metadata, never model fit."""
import copy
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB / "deployment/corporate-services-v4"), str(Path(__file__).parent)]
import lab03_envelope_v4 as envelope
import entity_estimator_v4 as estimator
import entity_runtime_v4 as runtime
import test_entity_runtime_v4 as runtime_fixture
import test_api_capture_admission_v3 as signed

MODEL, CAL, POLICY = "a" * 64, "b" * 64, "c" * 64


class Lab03EnvelopeV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signed.APICaptureAdmissionV3Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        signed.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.fixture = runtime_fixture.EntityRuntimeV4Tests("runTest")
        self.fixture.setUp()
        self.addCleanup(self.fixture.doCleanups)
        parent, batch, journal = self.fixture.prepared()
        self.projected = runtime.project(parent, API_full_source_pairs=[(batch, journal)])
        self.obs = self.projected.observations()[0].record()
        self.window = self.projected.windows()[0].as_record()
        self.assessment = self.projected.effects()[0]
        self.row = {"feature_id": self.obs["feature_id"],
            "identity": self.obs["identity"], "entity_key": estimator.observation_key(self.obs),
            "session_key": self.obs["support_session_id"], "model_sha256": MODEL,
            "calibration_sha256": CAL, "policy_sha256": POLICY,
            "distribution": [.02, .9, .02, .02, .02, .02], "candidate_state": 1,
            "accepted": False, "state": None, "alarm": False, "confidence": .9, "margin": .88,
            "reasons": ["confidence_below_POLICY_threshold"],
            "source_evidence_support": self.assessment["supported_states"],
            "observed_effects": self.assessment["observed_effects"],
            "observable_activity": self.assessment["observable_activity"],
            "original_scheduled_decision_epoch": self.window["scheduled_decision_epoch"],
            "OOD": {"flag": False, "distance": .2, "threshold": .3},
            "physical_actor_attribution": "unresolved", "automatic_defender_action_authorized": False}
        self.bundle = {"kind": "frozen_entity_state_and_effect_predictions_v4",
            "projection": self.projected.record(), "score_source_sha256": MODEL,
            "predictions": [self.row], "variant": "raw", "live_inference_latency_measured": False,
            "automatic_defensive_mutation_authorized": False}

    def make(self, bundle=None, **options):
        source = self.bundle if bundle is None else bundle
        args = {"feature_id": self.obs["feature_id"], "expected_bundle_sha256": envelope.sha(source),
            "expected_model_sha256": MODEL, "expected_calibration_sha256": CAL,
            "expected_policy_sha256": POLICY}
        args.update(options)
        return envelope.produce(self.projected, source, **args)

    def resolver(self, targets):
        return {"kind": "public_entity_target_resource_resolution_v1", "resolver_version": "fixture-v1",
            "public_catalog_sha256": "d" * 64,
            "binding": {k: copy.deepcopy(self.obs["identity"][k]) for k in
                ("public_entity_id", "server_session_id", "session_source_epoch", "target_scope_id")},
            "targets": targets, "configuration_versions": {"endpoint_version": 1, "binding_version": "fixture-b1"}}

    def processing(self):
        t = self.window["scheduled_decision_epoch"]
        return {"kind": "explicit_reference_clock_processing_receipts_v1",
            "reference_clock_id": self.obs["identity"]["reference_clock_id"],
            "feature_id": self.obs["feature_id"], "source_window_id": self.window["window_id"],
            "prediction_bundle_sha256": envelope.sha(self.bundle),
            "actual_admitted_at_interval": [t + 10, t + 10.01],
            "actual_computed_at_interval": [t + 11, t + 11.01],
            "receipt_ids": {"actual_admitted_at_interval": "fixture-explicit-admit",
                            "actual_computed_at_interval": "fixture-explicit-compute"}}

    def test_genuine_projection_thirteen_groups_and_no_invented_consumer_or_live_times(self):
        result = self.make().record()
        payload = result["payload"]
        self.assertEqual(set(payload), set(envelope.REQUIRED_GROUPS))
        timing = payload["original_timing"]
        self.assertEqual(set(timing), set(envelope.PRODUCER_TIMES))
        self.assertTrue(all(key not in timing for key in envelope.CONSUMER_TIMES))
        self.assertEqual(timing["original_logical_input_cutoff"], [self.window["scheduled_decision_epoch"]] * 2)
        self.assertIsNone(timing["actual_admitted_at_interval"])
        self.assertIsNone(timing["actual_computed_at_interval"])
        self.assertIsNone(timing["source_first_receipt_interval"])
        self.assertEqual(payload["entity_and_target_scope"]["status"], "scope_unresolved")
        self.assertFalse(result["operationally_admissible"])
        self.assertFalse(result["automatic_defender_action_authorized"])
        self.assertFalse(result["producer_TCB"]["prediction_model_execution_authenticated"])
        self.assertEqual(payload["source_support_mask"]["source_effect_admissibility_per_state"], self.assessment["supported_states"])
        self.assertFalse(payload["source_support_mask"]["benign_intent_or_physical_actor_attested"])
        self.assertIsNone(payload["source_support_mask"]["statistical_per_state_support"])

    def test_source_reports_and_unpinned_mutated_prediction_are_not_capabilities(self):
        args = dict(feature_id=self.obs["feature_id"], expected_bundle_sha256=envelope.sha(self.bundle),
            expected_model_sha256=MODEL, expected_calibration_sha256=CAL, expected_policy_sha256=POLICY)
        with self.assertRaisesRegex(envelope.EnvelopeError, "genuine_projected"):
            envelope.produce(self.projected.record(), self.bundle, **args)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["distribution"][0] += .001
        with self.assertRaisesRegex(envelope.EnvelopeError, "pinned_prediction_bundle"):
            envelope.produce(self.projected, changed, **args)
        changed["projection"]["private_oracle_loaded"] = True
        with self.assertRaisesRegex(envelope.EnvelopeError, "matching_retrospective_runtime"):
            self.make(changed)

    def test_other_entity_session_scope_or_model_cannot_be_attached_to_this_window(self):
        for key, value in (("session_key", "other-session"), ("entity_key", "other-entity"),
                           ("model_sha256", "e" * 64), ("calibration_sha256", "e" * 64),
                           ("policy_sha256", "e" * 64)):
            changed = copy.deepcopy(self.bundle)
            changed["predictions"][0][key] = value
            with self.assertRaises(envelope.EnvelopeError):
                self.make(changed)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["identity"]["target_scope_id"] = "other-target"
        with self.assertRaisesRegex(envelope.EnvelopeError, "entity_session_binding"):
            self.make(changed)

    def test_finite_distribution_candidate_and_acceptance_are_bound(self):
        for probabilities in ([.2] * 6, [True, 0, 0, 0, 0, 0], [-.1, 1.1, 0, 0, 0, 0], [0] * 5):
            changed = copy.deepcopy(self.bundle)
            changed["predictions"][0]["distribution"] = probabilities
            with self.assertRaisesRegex(envelope.EnvelopeError, "six_state_distribution"):
                self.make(changed)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["candidate_state"] = True
        with self.assertRaisesRegex(envelope.EnvelopeError, "explicit_q0_q5"):
            self.make(changed)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["confidence"] = .99
        with self.assertRaisesRegex(envelope.EnvelopeError, "confidence_distribution"):
            self.make(changed)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["accepted"] = True
        with self.assertRaisesRegex(envelope.EnvelopeError, "accepted_prediction_support"):
            self.make(changed)

    def test_per_state_mask_and_effects_must_match_genuine_projection(self):
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["source_evidence_support"][4] = True
        with self.assertRaisesRegex(envelope.EnvelopeError, "per_state_source_support"):
            self.make(changed)
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0]["observed_effects"] = [{"effect": "invented_child_chain"}]
        with self.assertRaisesRegex(envelope.EnvelopeError, "projected_effect_binding"):
            self.make(changed)

    def test_unavailable_distribution_stays_unknown_not_benign_or_a_uniform_model(self):
        changed = copy.deepcopy(self.bundle)
        changed["predictions"][0].update(distribution=None, candidate_state=None,
            confidence=None, margin=None, reasons=["source_family_not_in_TRAIN"])
        result = self.make(changed).record()["payload"]
        self.assertIsNone(result["state_distribution"])
        self.assertIsNone(result["state_acceptance_and_refusal_reasons"]["state"])
        self.assertFalse(result["state_acceptance_and_refusal_reasons"]["accepted"])
        self.assertEqual(result["observable_effects_and_configuration_versions"]["observable_activity"],
                         self.assessment["observable_activity"])
        for key, value in (("confidence", 99), ("margin", "stale-from-unrelated-model")):
            inconsistent = copy.deepcopy(changed)
            inconsistent["predictions"][0][key] = value
            with self.assertRaisesRegex(envelope.EnvelopeError, "cannot_have_confidence_or_margin"):
                self.make(inconsistent)
        for value in (float("nan"), float("inf")):
            malformed = copy.deepcopy(self.bundle)
            malformed["predictions"][0]["distribution"][0] = value
            with self.assertRaisesRegex(envelope.EnvelopeError, "finite_JSON_metadata"):
                self.make(malformed)

    def test_processing_receipts_explicit_pinned_and_never_replace_missing_source_first_receipt(self):
        receipts = self.processing()
        result = self.make(actual_reference_receipts=receipts,
                           expected_actual_receipts_sha256=envelope.sha(receipts)).record()
        self.assertEqual(result["payload"]["original_timing"]["actual_computed_at_interval"], receipts["actual_computed_at_interval"])
        self.assertIsNone(result["payload"]["original_timing"]["source_first_receipt_interval"])
        self.assertFalse(result["operationally_admissible"])
        receipts["reference_clock_id"] = "other-reference"
        with self.assertRaisesRegex(envelope.EnvelopeError, "clock_or_prediction"):
            self.make(actual_reference_receipts=receipts, expected_actual_receipts_sha256=envelope.sha(receipts))
        receipts = self.processing()
        receipts["actual_admitted_at_interval"] = [0, 0]
        with self.assertRaisesRegex(envelope.EnvelopeError, "admission_before_proof"):
            self.make(actual_reference_receipts=receipts, expected_actual_receipts_sha256=envelope.sha(receipts))

    def test_empty_or_missing_scope_never_expands_to_all_resources(self):
        for targets in (None, []):
            resolver = self.resolver(targets)
            scope = self.make(target_resolver=resolver, expected_target_resolver_sha256=envelope.sha(resolver)).record()["payload"]["entity_and_target_scope"]
            self.assertEqual(scope["status"], "scope_unresolved")
            self.assertIsNone(scope["targets"])
        resolver = self.resolver(["public-resource-fixture"])
        result = self.make(target_resolver=resolver, expected_target_resolver_sha256=envelope.sha(resolver)).record()
        self.assertEqual(result["payload"]["entity_and_target_scope"]["targets"], ["public-resource-fixture"])
        self.assertFalse(result["operationally_admissible"])
        resolver["binding"]["server_session_id"] = "different-parent-or-child"
        with self.assertRaisesRegex(envelope.EnvelopeError, "target_resolver_entity_or_scope"):
            self.make(target_resolver=resolver, expected_target_resolver_sha256=envelope.sha(resolver))

    def test_closed_metadata_does_not_accept_private_extra_fields_and_output_is_immutable(self):
        resolver = self.resolver(["public-resource-fixture"])
        resolver["private_actor_role"] = "progression"
        with self.assertRaisesRegex(envelope.EnvelopeError, "closed_public_target_resolver"):
            self.make(target_resolver=resolver, expected_target_resolver_sha256=envelope.sha(resolver))
        produced = self.make()
        returned = produced.record()
        returned["payload"]["state_distribution"][0] = 99
        self.assertEqual(produced.record()["payload"]["state_distribution"], self.row["distribution"])
        with self.assertRaises(AttributeError):
            produced._raw = b"forged"
        with self.assertRaisesRegex(envelope.EnvelopeError, "producer_factory"):
            envelope.ProducedLab03EnvelopeV4(returned)


if __name__ == "__main__":
    unittest.main()
