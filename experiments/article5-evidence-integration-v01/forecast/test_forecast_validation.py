"""Synthetic contract tests only; none are empirical defense experiments."""
import copy
import unittest

from forecast_validation import canonical_sha256, observation_pin_id, validate


def pin(bundle):
    trust = {f + "_canonical_sha256": canonical_sha256(bundle[f]) for f in ("assignments", "metrics")}
    trust["expected_assignments"] = copy.deepcopy(bundle["assignments"])
    for group, id_field in (("forecasts", "forecast_id"), ("receipts", "receipt_id"), ("contexts", "context_receipt_id")):
        trust[group] = {o[id_field]: {"canonical_sha256": canonical_sha256(o), "evidence_grade": "test_fixture"}
                        for o in bundle[group]}
    trust["observations"] = {observation_pin_id(o): {"canonical_sha256": canonical_sha256(o), "evidence_grade": "test_fixture"}
                             for o in bundle["observations"]}
    return trust


def fixture():
    binding = dict(study_id="fixture-only", run_id="run-1", assignment_id="a-1",
                   episode_id="episode-1", stage="evaluation", context_id="profile-1",
                   target_id="fixture-target", session_id="fixture-session", policy_id="policy-1")
    forecast_binding = dict(forecast_id="run-1/U1", forecast_version="U1", forecast_sha256="1"*64)
    assignment = dict(binding, **forecast_binding, role="policy_evaluation", history_id="h1")
    forecast = dict(forecast_binding, study_id=binding["study_id"], run_id="run-1", context_id="profile-1",
                    available_at="2026-01-01T10:00:00Z", training_ended_at="2026-01-01T09:00:00Z",
                    allowed_stages=["evaluation"], allowed_target_ids=["fixture-target"],
                    bounds={"aS": {"latency": "10", "cpu": "100"}}, units={"latency": "ms", "cpu": "%"})
    receipt = {k: assignment[k] for k in ("study_id", "run_id", "stage", "context_id", "forecast_id", "forecast_sha256")}
    receipt.update(receipt_id="receipt-1", kind="frozen_before_stage", assignment_ids=["a-1"],
                   forecast_available_at=forecast["available_at"], stage_started_at="2026-01-01T10:01:00Z",
                   stage_precedes_all_decisions=True)
    context = {k: assignment[k] for k in ("study_id", "run_id", "stage", "context_id", "target_id", "forecast_id", "forecast_sha256")}
    context.update(context_receipt_id="context-receipt-1", verdicts={"a-1": True})
    observation = dict(binding, **forecast_binding, action_id="aS", forecast_status="issued",
                       receipt_id="receipt-1", context_receipt_id="context-receipt-1", context_match=True,
                       metrics={"latency": {"value": "3.5", "unit": "ms", "final": True},
                                "cpu": {"value": "50", "unit": "%", "final": True}})
    return dict(metrics={"latency": {"unit": "ms", "minimum": "0"},
                         "cpu": {"unit": "%", "minimum": "0", "maximum": "100"}},
                forecasts=[forecast], receipts=[receipt], contexts=[context],
                assignments=[assignment], observations=[observation])


class ForecastContractTests(unittest.TestCase):
    def setUp(self):
        self.b = fixture()

    def check(self, trust=None):
        return validate(self.b, trust if trust is not None else pin(self.b))

    def record(self, trust=None):
        return self.check(trust)["records"][0]

    def test_batch_fixation_without_per_decision_timestamp(self):
        r = self.record()
        self.assertEqual(r["status"], "covered")
        self.assertEqual(r["evidence_status"], "verified_against_pinned_receipts")
        self.assertTrue(r["components"]["cpu"]["domain_saturating"])

    def test_explicit_decision_before_forecast_rejected_in_batch_mode(self):
        self.b["observations"][0]["decision_at"] = "2026-01-01T09:59:00Z"
        r = self.record()
        self.assertEqual(r["evidence_status"], "invalid_evidence")
        self.assertIn("forecast_not_available_before_explicit_decision", r["issues"])
        self.assertIn("explicit_decision_precedes_attested_stage", r["issues"])

    def test_explicit_decision_after_measurement_rejected_in_batch_mode(self):
        self.b["observations"][0].update(decision_at="2026-01-01T10:05:00Z", observation_started_at="2026-01-01T10:02:00Z")
        r = self.record()
        self.assertEqual(r["evidence_status"], "invalid_evidence")
        self.assertIn("explicit_decision_after_observation_start", r["issues"])

    def test_modified_metric_value_or_final_cannot_reuse_pinned_observation(self):
        for field, altered in (("value", "0"), ("final", False)):
            with self.subTest(field=field):
                self.b = fixture(); trust = pin(self.b)
                self.b["observations"][0]["metrics"]["latency"][field] = altered
                r = self.record(trust)
                self.assertEqual(r["evidence_status"], "invalid_evidence")
                self.assertIn("observation_payload_differs_from_pinned_receipt", r["issues"])

    def test_late_forecast_detected_even_when_numerically_covered(self):
        self.b["forecasts"][0]["available_at"] = "2026-01-01T11:00:00Z"
        self.b["receipts"][0]["forecast_available_at"] = "2026-01-01T11:00:00Z"
        r = self.record()
        self.assertEqual(r["status"], "unknown")
        self.assertEqual(r["numerical_joint"], "covered")
        self.assertIn("forecast_not_available_strictly_before_decision_or_stage", r["issues"])

    def test_future_training_data_rejected(self):
        self.b["forecasts"][0]["training_ended_at"] = "2026-01-01T10:05:00Z"
        self.assertIn("future_training_data_leakage", self.record()["issues"])

    def test_missing_receipt_is_missing_metadata_not_bad_forecast(self):
        self.b["receipts"] = []
        r = self.record()
        self.assertEqual(r["evidence_status"], "missing_metadata_for_new_validator")
        self.assertEqual(r["numerical_joint"], "covered")
        self.assertEqual(r["eligible_joint"], "unknown")

    def test_per_decision_receipt_and_timezone_order(self):
        receipt = self.b["receipts"][0]
        receipt.update(kind="per_decision", decision_at="2026-01-01T13:02:00+03:00")
        self.b["observations"][0]["decision_at"] = receipt["decision_at"]
        self.assertEqual(self.record()["status"], "covered")
        receipt["decision_at"] = "2026-01-01T12:59:00+03:00"
        self.b["observations"][0]["decision_at"] = receipt["decision_at"]
        self.assertEqual(self.record()["evidence_status"], "invalid_evidence")

    def test_undefined_component_cannot_be_joint_covered(self):
        self.b["observations"][0]["metrics"]["latency"]["value"] = None
        r = self.record()
        self.assertEqual(r["eligible_joint"], "unknown")
        self.assertEqual(self.check()["summary"]["coverage_denominator"], 0)
        self.assertIsNone(self.check()["summary"]["descriptive_coverage_among_known_comparable"])

    def test_observed_exceedance_with_other_unknown_is_still_failure(self):
        self.b["observations"][0]["metrics"]["latency"]["value"] = "11"
        self.b["observations"][0]["metrics"]["cpu"]["final"] = False
        r = self.record()
        self.assertEqual(r["eligible_joint"], "exceeded")
        self.assertTrue(r["partial_observation_proves_exceedance"])
        self.assertFalse(r["fully_defined"])

    def test_not_final_metric_never_certifies_an_exceedance(self):
        self.b["observations"][0]["metrics"]["latency"].update(value="99", final=False)
        self.assertEqual(self.record()["numerical_joint"], "unknown")

    def test_missing_observation_keeps_assignment(self):
        self.b["observations"] = []
        result = self.check()
        self.assertEqual(result["summary"]["assigned"], 1)
        self.assertEqual(result["summary"]["unknown"], 1)
        self.assertEqual(result["groups"]["after_selection_by_policy"][0]["assigned"], 1)

    def test_decision_cannot_follow_observation_start(self):
        self.b["observations"][0]["observation_started_at"] = "2026-01-01T10:00:30Z"
        self.assertIn("decision_or_stage_after_observation_start", self.record()["issues"])

    def test_context_mismatch_is_not_coverage(self):
        self.b["contexts"][0]["verdicts"]["a-1"] = False
        self.b["observations"][0]["context_match"] = False
        result = self.check()
        self.assertEqual(result["summary"]["context_mismatch"], 1)
        self.assertEqual(result["summary"]["coverage_denominator"], 0)

    def test_context_receipt_for_other_target_rejected(self):
        self.b["contexts"][0]["target_id"] = "other"
        self.assertIn("context_receipt_binding_mismatch_target_id", self.record()["issues"])

    def test_forecast_version_swap_detected(self):
        self.b["observations"][0]["forecast_version"] = "U2"
        self.assertIn("mismatched_forecast_version", self.record()["issues"])

    def test_forecast_artifact_hash_swap_detected(self):
        self.b["observations"][0]["forecast_sha256"] = "2"*64
        self.assertIn("mismatched_forecast_sha256", self.record()["issues"])

    def test_mutated_bound_cannot_reuse_pinned_version(self):
        trust = pin(self.b)
        self.b["forecasts"][0]["bounds"]["aS"]["latency"] = "999"
        self.assertIn("forecast_payload_differs_from_pinned_receipt", self.record(trust)["issues"])

    def test_selected_action_must_be_in_forecast_table(self):
        self.b["observations"][0]["action_id"] = "not_forecast"
        self.assertIn("selected_action_absent_from_frozen_table", self.record()["issues"])

    def test_refusal_is_not_success(self):
        self.b["observations"][0]["forecast_status"] = "refused"
        summary = self.check()["summary"]
        self.assertEqual(summary["refused"], 1)
        self.assertEqual(summary["covered"], 0)
        self.assertIsNone(summary["descriptive_coverage_among_known_comparable"])

    def test_non_numeric_nonfinite_and_bad_unit_are_undefined(self):
        for value in (True, "NaN", "Infinity", "-Infinity", "n/a"):
            with self.subTest(value=value):
                self.b["observations"][0]["metrics"]["latency"]["value"] = value
                self.assertEqual(self.record()["status"], "unknown")
        self.b["observations"][0]["metrics"]["latency"].update(value="3.5", unit="s")
        self.assertEqual(self.record()["components"]["latency"]["issue"], "metric_unit_mismatch")

    def test_duplicate_identity_is_ambiguous(self):
        duplicate = copy.deepcopy(self.b["observations"][0])
        duplicate["metrics"]["latency"]["value"] = "99"
        self.b["observations"].append(duplicate)
        result = self.check()
        self.assertEqual(result["summary"]["assigned"], 1)
        self.assertEqual(result["summary"]["invalid_evidence"], 1)

    def test_unassigned_observation_never_enters_denominator(self):
        extra = copy.deepcopy(self.b["observations"][0]); extra["assignment_id"] = "extra"
        self.b["observations"].append(extra)
        result = self.check()
        self.assertEqual(len(result["unexpected_observation_identities"]), 1)
        self.assertEqual(result["summary"]["assigned"], 1)

    def test_same_version_label_in_another_run_is_not_merged(self):
        other = fixture()
        for group in ("forecasts", "receipts", "contexts", "assignments", "observations"):
            for entry in other[group]:
                entry["run_id"] = "run-2"
                entry["forecast_id"] = "run-2/U1"
                if "receipt_id" in entry: entry["receipt_id"] = "receipt-2"
                if "context_receipt_id" in entry: entry["context_receipt_id"] = "context-receipt-2"
            self.b[group].extend(other[group])
        result = self.check()
        self.assertEqual(result["summary"]["assigned"], 2)
        self.assertEqual(result["summary"]["covered"], 2)
        self.assertEqual(len(result["groups"]["by_stage_version"]), 2)

    def test_assignment_change_detected_against_external_manifest(self):
        trust = pin(self.b)
        self.b["assignments"][0]["policy_id"] = "changed"
        self.b["observations"][0]["policy_id"] = "changed"
        self.assertIn("altered_assignments_manifest", self.record(trust)["issues"])

    def test_assignment_deletion_cannot_reduce_external_denominator(self):
        trust = pin(self.b)
        self.b["assignments"] = []
        self.b["observations"] = []
        result = self.check(trust)
        self.assertEqual(result["summary"]["assigned"], 1)
        self.assertEqual(result["summary"]["unknown"], 1)
        self.assertIn("altered_assignments_manifest", result["manifest_issues"])

    def test_inconsistent_external_assignment_manifest_is_reported(self):
        trust = pin(self.b)
        trust["expected_assignments"][0]["policy_id"] = "unexpected"
        self.assertIn("internally_inconsistent_external_assignment_manifest", self.check(trust)["manifest_issues"])

    def test_no_probability_assertion_is_emitted(self):
        self.assertIsNone(self.check()["summary"]["probability_guarantee"])


if __name__ == "__main__":
    unittest.main()
