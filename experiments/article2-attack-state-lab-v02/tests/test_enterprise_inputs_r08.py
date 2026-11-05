"""Signed source fixtures for the r08 context boundary; no measured accuracy."""
import copy
import hashlib
from pathlib import Path
import tempfile
import unittest

import enterprise_inputs_r08 as inputs
import test_native_context_v2 as native_fixture


class EnterpriseInputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        native_fixture.NativeAuthorizationV2Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        native_fixture.NativeAuthorizationV2Tests.tearDownClass()

    def loaded(self, root, *, approved=False, role_until=None):
        source = native_fixture.NativeAuthorizationV2Tests(methodName="runTest")
        profile = source.profile()
        profile[inputs.ENROLLMENT_FIELD] = {
            "schema_version": 1, "service_classes": {"DMZ": "application_host", "INTERNAL": "internal_service"},
            "interaction_classes": {"open_session": "native_session", "inventory": "native_inventory",
                                    "remote_inventory": "native_remote", "read_fixture": "native_collection"},
            "principal_roles": [{"principal_id": "qa_tr", "role": "quality_assurance",
                                 "valid_from_epoch": native_fixture.T-10,
                                 "valid_until_epoch": native_fixture.T+10 if role_until is None else role_until}]}
        source.profile = lambda: copy.deepcopy(profile)
        registry = source.signed(approved=approved)
        path = source.write_index(root, {"DMZ": source.fixture("DMZ", registry)})
        output = root/"prepared"
        result = native_fixture.prepare.prepare(path, hashlib.sha256(path.read_bytes()).hexdigest(), output)
        rows, checked, native, _, authorization = native_fixture.prepare.load_prepared(output, result["manifest_sha256"])
        return rows, checked, native, authorization

    def test_role_is_enrolled_business_role_not_principal_type_or_permission(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            batch = inputs.admit_inputs(rows, profile, authorization, native)
            contexts, diagnostics = inputs.contexts_for(batch)
            self.assertTrue(all(row["principal_role"] == "quality_assurance" for row in contexts))
            self.assertTrue(all(row["service_class"] == "application_host" for row in contexts))
            self.assertTrue(all(row["interaction_class"] == "mixed" for row in contexts))
            self.assertTrue(all(not row["context_is_benign_label"] for row in diagnostics))
            self.assertEqual(rows, batch.records)

    def test_expired_role_never_uses_authenticated_principal_type_as_role(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder), role_until=native_fixture.T-.5)
            contexts, diagnostics = inputs.contexts_for(inputs.admit_inputs(rows, profile, authorization, native))
            self.assertTrue(all(row["principal_role"] is None for row in contexts))
            self.assertIn("authenticated_business_role_unavailable", diagnostics[0]["reasons"])

    def test_changed_profile_or_client_role_refuses_before_features(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            changed = copy.deepcopy(profile)
            changed[inputs.ENROLLMENT_FIELD]["principal_roles"][0]["role"] = "administrator"
            with self.assertRaisesRegex(ValueError, "exact windows and profile"):
                inputs.admit_inputs(rows, changed, authorization, native)
            changed = copy.deepcopy(rows)
            changed[0]["events"][0]["principal_role"] = "administrator"
            with self.assertRaisesRegex(ValueError, "exact windows and profile"):
                inputs.admit_inputs(changed, profile, authorization, native)

    def test_returned_records_are_detached_and_truth_is_forbidden(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            batch = inputs.admit_inputs(rows, profile, authorization, native)
            changed = batch.records; changed[0]["events"][0]["route"] = "forged"
            self.assertEqual(batch.records, rows)
            changed = copy.deepcopy(rows); changed[0]["state_label"] = 3
            with self.assertRaisesRegex(ValueError, "ground truth"):
                inputs.admit_inputs(changed, profile, authorization, native)

    def test_existing_outcome_guard_still_rejects_q4_without_target_session(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            batch = inputs.admit_inputs(rows, profile, authorization, native)
            q4 = [[.002, .002, .002, .002, .99, .002] for _ in rows]
            decisions = inputs.evidence_applicability(batch, q4)
            self.assertTrue(all(not decision["applicable"] for decision in decisions))
            self.assertTrue(all("missing_native_remote_session" in decision["reasons"] for decision in decisions))
            self.assertTrue(all(decision["observed_effects"] for decision in decisions))

    def test_approved_dual_use_retains_effects_and_refuses_categorical_attack(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder), approved=True)
            batch = inputs.admit_inputs(rows, profile, authorization, native)
            q3 = [[.002, .002, .002, .99, .002, .002] for _ in rows]
            decisions = inputs.evidence_applicability(batch, q3)
            self.assertTrue(all(not decision["applicable"] for decision in decisions))
            self.assertTrue(all("conservative_approved_native_dual_use_uncertain" in decision["reasons"] for decision in decisions))

    def test_no_distribution_does_not_invent_normal_state_or_confidence(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            decisions = inputs.evidence_applicability(inputs.admit_inputs(rows, profile, authorization, native), [None]*len(rows))
            self.assertTrue(all(decision["reasons"] == ["model_distribution_unavailable"] for decision in decisions))
            self.assertTrue(all("candidate_state" not in decision for decision in decisions))

    def test_numeric_strings_cannot_change_the_candidate_state_by_lexicographic_order(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            batch = inputs.admit_inputs(rows, profile, authorization, native)
            numeric = [[.01, .01, .01, .95, .01, .01] for _ in rows]
            self.assertTrue(all(value["candidate_state"] == 3 for value in inputs.evidence_applicability(batch, numeric)))
            strings = [["1e-2", "1e-2", "1e-2", "0.95", "1e-2", "1e-2"] for _ in rows]
            with self.assertRaisesRegex(ValueError, "six-state"):
                inputs.evidence_applicability(batch, strings)

    def test_reserved_mixed_name_cannot_alias_an_enrolled_single_operation(self):
        profile = {inputs.ENROLLMENT_FIELD: {"schema_version": 1, "service_classes": {"asset": "service"},
                   "interaction_classes": {"operation": "mixed"}, "principal_roles": []}}
        with self.assertRaisesRegex(ValueError, "context class"):
            inputs.validate_enrollment(profile)

    def test_normalizer_allowed_sources_do_not_assert_sensor_health(self):
        with tempfile.TemporaryDirectory() as folder:
            rows, profile, native, authorization = self.loaded(Path(folder))
            normalized = inputs.admit_inputs(rows, profile, authorization, native).normalized_records()
            for row in normalized:
                self.assertNotIn("available_sources", row)
                self.assertEqual(row["source_availability_status"], "unmeasured")
                self.assertEqual(row["observed_sources"], sorted({event["source"] for event in row["events"]}))

    def test_protocol_lf_pin_and_overlapping_role_intervals(self):
        self.assertEqual(inputs.load_protocol()["protocol_id"], "lab02-enterprise-state-r08")
        with self.assertRaisesRegex(ValueError, "pinned"):
            inputs.load_protocol(expected_sha256="0"*64)
        profile = {inputs.ENROLLMENT_FIELD: {"schema_version": 1, "service_classes": {"asset": "service"},
                   "interaction_classes": {"operation": "interaction"}, "principal_roles": [
                       {"principal_id": "person", "role": "employee", "valid_from_epoch": 0, "valid_until_epoch": 10},
                       {"principal_id": "person", "role": "admin", "valid_from_epoch": 9, "valid_until_epoch": 20}]}}
        with self.assertRaisesRegex(ValueError, "overlapping"):
            inputs.validate_enrollment(profile)


if __name__ == "__main__":
    unittest.main()
