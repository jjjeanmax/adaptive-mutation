"""Source fixtures only: registry signatures never stand in for raw provenance."""
import copy
import unittest
from unittest.mock import patch

import test_authz_context as signatures
import authorization_evidence as evidence
from evaluator_runtime import evaluate_windows


class AuthorizationAdmissionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        signatures.AuthorizationContextTests.setUpClass()
        cls.helper = signatures.AuthorizationContextTests()

    @classmethod
    def tearDownClass(cls):
        signatures.AuthorizationContextTests.tearDownClass()

    def fixture(self):
        registry = self.helper.registry()
        assessment = self.helper.context(registry)
        profile = self.helper.profile()
        records = [{"family_id": "actual-session-fixture", "window_index": 2,
                    "clock_domain": "run_relative", "window_seconds": 1.,
                    "window_start_s": 2., "window_end_s": 3.,
                    "events": [{"event_id": "protected-event-fixture", "source": "endpoint",
                                "operation": "discovery_action", "target": "DMZ",
                                "occurred_s": 2.1, "received_s": 2.5}],
                    "source_context": assessment.source_context}]
        assessments = {"protected-event-fixture": assessment}
        # Explicitly artificial association: production loaders must replay
        # the protected session/kernel records before calling this factory.
        snapshot = evidence.verified_context_admission(records, profile, assessments,
            {"kind": "unit_fixture_not_measured_evidence", "raw_association": "fixture-only"})
        return records, profile, assessments, snapshot

    def test_exact_records_admit_and_repeated_variant_inputs_stay_usable(self):
        records, profile, _, snapshot = self.fixture()
        first = evidence.admit_authorization_windows(records, profile, snapshot)
        second = evidence.admit_authorization_windows(copy.deepcopy(records), profile, snapshot)
        self.assertEqual(first, second)
        self.assertEqual((first["events"], first["windows"]), (1, 1))
        self.assertEqual(first["snapshot_sha256"], snapshot.snapshot_sha256)

    def test_context_assessment_does_not_authorize_changed_actor_time_action_or_binding(self):
        records, profile, _, snapshot = self.fixture()
        changes = [lambda rows: rows[0]["events"][0].update(received_s=2.6),
                   lambda rows: rows[0]["events"][0].update(target="INTERNAL"),
                   lambda rows: rows[0]["events"][0].update(operation="collection_action"),
                   lambda rows: rows[0].update(family_id="other-principal"),
                   lambda rows: rows[0].update(source_context={"identity_verified": True}),
                   lambda rows: rows[0].update(correlation={"entity_verified": True})]
        for change in changes:
            rows = copy.deepcopy(records); change(rows)
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                evidence.admit_authorization_windows(rows, profile, snapshot)
        changed_profile = copy.deepcopy(profile); changed_profile["max_observation_age_s"] = 999
        with self.assertRaises(ValueError):evidence.admit_authorization_windows(records, changed_profile, snapshot)

    def test_serialized_claims_missing_events_and_duplicate_rows_refuse(self):
        records, profile, assessments, snapshot = self.fixture()
        serialized = {key: value.to_dict() for key, value in assessments.items()}
        for value in (None, serialized, {"admitted": True}):
            with self.subTest(value=type(value).__name__), self.assertRaises(ValueError):
                evidence.admit_authorization_windows(records, profile, value)
        with self.assertRaises(ValueError):evidence.verified_context_admission(records, profile, serialized, {"unit": True})
        with self.assertRaises(ValueError):evidence.verified_context_admission(records, profile, {}, {"unit": True})
        with self.assertRaises(ValueError):evidence.admit_authorization_windows(records+records, profile, snapshot)
        with self.assertRaises(ValueError):evidence.ContextAdmission({}, "a"*64, {}, {})

    def test_snapshot_is_immutable_and_provenance_copy_cannot_change_receipt(self):
        records, profile, _, snapshot = self.fixture()
        original = snapshot.snapshot_sha256
        snapshot.provenance["raw_association"] = "changed"
        with self.assertRaises(TypeError):snapshot.assessments_by_event["injected"] = object()
        with self.assertRaises(AttributeError):snapshot._profile = "x"
        self.assertEqual(snapshot.snapshot_sha256, original)
        self.assertTrue(evidence.admit_authorization_windows(records, profile, snapshot)["applicable"])

    def test_runtime_refuses_context_before_any_vectorization_or_model_access(self):
        records, profile, _, snapshot = self.fixture()
        with patch("evaluator_runtime.vectorize_records") as vectorize:
            with self.assertRaises(ValueError):evaluate_windows(records, {}, enterprise_profile=profile)
            changed = copy.deepcopy(records); changed[0]["events"][0]["occurred_s"] = 2.2
            with self.assertRaises(ValueError):evaluate_windows(changed, {}, enterprise_profile=profile, authorization_evidence=snapshot)
            vectorize.assert_not_called()

    def test_retained_assessment_object_cannot_change_after_source_admission(self):
        records, profile, assessments, snapshot = self.fixture()
        assessments['protected-event-fixture'].available = False
        with self.assertRaises(ValueError):evidence.admit_authorization_windows(records, profile, snapshot)

    def test_legacy_profile_does_not_gain_an_implicit_authorization_requirement(self):
        self.assertEqual(evidence.admit_authorization_windows([], {}, None),
                         {"required": False, "applicable": True, "snapshot_sha256": None})

    def test_native_discovery_or_successful_mtls_cannot_alone_support_recon_or_credentials(self):
        records, profile, _, _ = self.fixture()
        for state in (1, 2):
            self.assertFalse(evidence.assess_state_source_support(records[0], state, profile)['applicable'])
        self.assertIsNone(evidence.assess_state_source_support(records[0], 1, {}))
        row = {'events': [{'source': 'auth', 'operation': 'remote_session_open', 'result': 'success'}]}
        self.assertFalse(evidence.assess_state_source_support(row, 2, profile)['applicable'])
        row['events'].append({'source': 'auth', 'operation': 'auth_attempt', 'result': 'failure'})
        result = evidence.assess_state_source_support(row, 2, profile)
        self.assertTrue(result['applicable'])
        self.assertIn('neither positive attack support', result['interpretation'])
        self.assertTrue(evidence.assess_state_source_support({'events':[{'source':'http','operation':'http_request'}]}, 1, profile)['applicable'])

    def test_all_variants_apply_dual_use_symmetry_without_mutating_bound_inputs(self):
        from test_r07_runtime_variants import all_tiers
        from test_r07_corporate_output import FixedStates
        records, profile, _, snapshot = self.fixture()
        original = copy.deepcopy(records)
        for tier in ('P1', 'P2', 'P3'):
            models = all_tiers(); models['state_models'][tier] = FixedStates([3])
            result = evaluate_windows(records, models, enterprise_profile=profile,
                                      authorization_evidence=snapshot, variant=tier)['results'][0]
            self.assertFalse(result['authorization_outcomes']['applicable'])
            self.assertIn('conservative_approved_native_dual_use_uncertain',
                          result['authorization_outcomes']['reasons'])
            self.assertIsNone(result['predicted_state'])
            self.assertFalse(result['attack_detected'])
        self.assertEqual(records, original)


if __name__ == "__main__":unittest.main()
