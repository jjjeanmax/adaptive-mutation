"""Negative q2 boundary regressions; no fitting, traffic or artifact rewriting."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import uuid

from enterprise_applicability import assess_applicability
from evaluator_runtime import evaluate_windows
from q2_support import (assess_q2_support, validate_q2_support_profile, load_q2_iam_snapshot,
                        load_q2_calibration, admit_q2_iam_windows, Q2IAMSnapshot, Q2Calibration,
                        POSITIVE_POLICY_ID, IAM_SCHEMA)
from test_r07_corporate_output import FixedStates, window
from test_r07_runtime_variants import all_tiers


ROOT = Path(__file__).parents[1]


def profile():
    return json.loads((ROOT / "config/enterprise_profile_r07_v5_q2_support.json").read_text())


def auth(identifier="auth-a", *, result="success", instant=.2, received=None, account="account-a", **extra):
    return {"event_id": identifier, "source": "auth", "operation": "auth_attempt", "result": result,
            "occurred_s": instant, "received_s": instant + .05 if received is None else received,
            "target": "identity", "object_id": account, "session_id": "observed-session", **extra}


def normal_login():
    row = window(sources=("http",))
    row["events"][0].update(operation="http_request", result="success", method="POST",
                             route="/api/login", status=200)
    row["events"].append(auth())
    return row


class Q2SupportTests(unittest.TestCase):
    def test_successful_login_changes_only_supported_decision_not_frozen_probabilities_all_tiers(self):
        old = json.loads((ROOT / "config/enterprise_profile_r07.json").read_text())
        for tier in ("P1", "P2", "P3"):
            with self.subTest(tier=tier):
                bundle = all_tiers()
                bundle["state_models"][tier] = FixedStates([2])
                before = evaluate_windows([normal_login()], copy.deepcopy(bundle), variant=tier,
                                          enterprise_profile=old)["results"][0]
                after = evaluate_windows([normal_login()], copy.deepcopy(bundle), variant=tier,
                                         enterprise_profile=profile())["results"][0]
                self.assertEqual(before["decision"], "accepted")
                self.assertTrue(before["attack_detected"])
                self.assertEqual(before["state_distribution"], after["state_distribution"])
                self.assertEqual(before["attack_threshold"], after["attack_threshold"])
                self.assertEqual(after["decision"], "abstain")
                self.assertIsNone(after["predicted_state"])
                self.assertFalse(after["attack_detected"])
                self.assertEqual(after["applicability"]["q2_support"]["credential_diagnostics"]["successful_auth_attempts"], 1)

    def test_legacy_profiles_keep_original_output_shape_and_q2_path(self):
        row = normal_login()
        self.assertIsNone(assess_q2_support(row, 2, {}))
        result = assess_applicability(row, 2, {})
        self.assertTrue(result["applicable"])
        self.assertNotIn("q2_support", result)
        self.assertEqual(set(result), {"applicable", "reasons", "profile_id", "identity_basis",
                                       "observed_sources", "interpretation"})

    def test_single_failure_and_uncalibrated_burst_do_not_authorize_q2(self):
        for count in (1, 12):
            row = window()
            row["events"] = [auth(str(i), result="failure", instant=i / 10) for i in range(count)]
            result = assess_q2_support(row, 2, profile())
            self.assertFalse(result["applicable"])
            self.assertIn("q2_credential_pattern_uncalibrated", result["reasons"])
            self.assertEqual(result["credential_diagnostics"]["failed_auth_attempts"], count)
            self.assertFalse(result["credential_diagnostics"]["counts_authorize_state"])

    def test_source_names_status_alerts_model_labels_and_caller_flags_are_not_positive_proof(self):
        for source, operation in (("waf", "security_alert"), ("application", "exploit_attempt"),
                                  ("http", "http_request"), ("auth", "auth_attempt")):
            row = window()
            row["events"] = [auth(source=source, operation=operation, result="denied", status=403,
                                  verified=True, q2_evidence_verified=True)]
            row.update(q2_evidence={"verified": True}, detected_behaviors=[{"behavior": "brute_force", "score": 1.0}])
            result = assess_q2_support(row, 2, profile())
            self.assertFalse(result["applicable"])
            self.assertFalse(result["positive_admission_implemented"])

    def test_identity_allowlist_and_qa_permission_never_force_benign_or_authorize_q2(self):
        row = normal_login()
        row["events"][0]["source_context"] = {"identity_verified": True, "allowlisted": True,
            "approved_ticket_active": True, "scope_match": True, "window_valid": True}
        original = copy.deepcopy(row)
        result = assess_q2_support(row, 2, profile())
        self.assertFalse(result["applicable"])
        self.assertNotIn("predicted_state", result)
        self.assertEqual(row, original)

    def test_changed_receipt_cannot_multiply_stable_auth_attempts(self):
        row = window()
        row["events"] = [auth(result="failure"), auth(result="failure", received=.9)]
        value = assess_q2_support(row, 2, profile())["credential_diagnostics"]
        self.assertEqual(value["failed_auth_attempts"], 1)
        self.assertEqual(value["duplicate_stable_auth_ids"], 1)
        row["events"][1]["result"] = "success"
        value = assess_q2_support(row, 2, profile())["credential_diagnostics"]
        self.assertEqual(value["unique_auth_attempts"], 0)
        self.assertEqual(value["conflicting_stable_auth_ids"], 1)

    def test_diagnostics_use_occurrence_lookback_without_returning_account_values(self):
        row = window()
        row["events"] = [auth("old", result="failure", instant=0),
                         auth("new", result="failure", instant=61, account="sensitive-account-name")]
        value = assess_q2_support(row, 2, profile())["credential_diagnostics"]
        self.assertEqual(value["failed_auth_attempts"], 1)
        self.assertEqual(value["distinct_failed_account_targets"], 1)
        self.assertNotIn("sensitive-account-name", json.dumps(value))

    def test_other_candidate_states_retain_the_same_applicability_reasons(self):
        old = json.loads((ROOT / "config/enterprise_profile_r07.json").read_text())
        for candidate in (0, 1, 3, 4, 5):
            before = assess_applicability(normal_login(), candidate, old)
            after = assess_applicability(normal_login(), candidate, profile())
            self.assertEqual(before["reasons"], after["reasons"])
            self.assertEqual(before["applicable"], after["applicable"])
            self.assertFalse(after["q2_support"]["required"])

    def test_configuration_cannot_flip_a_boolean_into_positive_admission(self):
        for field in ("enabled", "calibrated"):
            bad = profile()
            bad["q2_support_contract"]["credential_pattern"][field] = True
            with self.assertRaisesRegex(ValueError, "positive admission"):
                validate_q2_support_profile(bad)
        bad = profile()
        bad["q2_support_contract"]["target_exploitation_evidence"]["status"] = "verified"
        with self.assertRaisesRegex(ValueError, "not implemented"):
            validate_q2_support_profile(bad)

    def test_invalid_version_unknown_fields_nonfinite_and_ambiguous_parameters_refuse(self):
        changes = [("lookback_s", float("nan")), ("lookback_s", True),
                   ("min_unique_failed_attempts", 1), ("min_unique_failed_attempts", True),
                   ("min_failure_fraction", 1.1), ("min_distinct_accounts", 99)]
        for field, value in changes:
            bad = profile()
            bad["q2_support_contract"]["credential_pattern"][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                validate_q2_support_profile(bad)
        for field, value in (("schema_version", 2), ("extra", "unknown")):
            bad = profile()
            bad["q2_support_contract"][field] = value
            with self.assertRaises(ValueError):validate_q2_support_profile(bad)


def positive_profile():
    """Unit fixture enrollment only; no deployed/calibrated policy is created."""
    value = profile()
    policy = value["q2_support_contract"]
    policy.update(schema_version=2, policy_id=POSITIVE_POLICY_ID, calibration_artifact_sha256=None)
    policy["credential_pattern"].update(enabled=True, parameter_basis="external_calibration_artifact_required")
    folder = ROOT / "deployment/corporate-services"
    policy["iam_evidence"] = {"source_schema_id": IAM_SCHEMA, "sensor_id": "internal-api", "asset_id": "INTERNAL",
        "trusted_proxy": "10.10.10.10/32",
        "capture_source_sha256": hashlib.sha256((folder/"capture_observations.py").read_bytes()).hexdigest(),
        "adapter_source_sha256": hashlib.sha256((folder/"prepare_measured_windows.py").read_bytes()).hexdigest()}
    return value


def calibration_fixture(root, value, *, change=None):
    """External-annotation/count-summary fixture; never a live calibration."""
    policy = value["q2_support_contract"]
    parameters = {key: policy["credential_pattern"][key] for key in
                  ("lookback_s", "min_unique_failed_attempts", "min_distinct_accounts", "min_failure_fraction")}
    cases = []
    for index in range(41):
        attack = index % 2 == 0
        count = 8 if attack else 1
        cases.append({"case_id": "unit-case-"+str(index), "split": "calibration" if index == 0 else "validation",
                      "source_run_id": hashlib.sha256(("run-"+str(index)).encode()).hexdigest(),
                      "capture_manifest_sha256": hashlib.sha256(("capture-"+str(index)).encode()).hexdigest(),
                      "event_ids": [f"unit-case-{index}-event-{n}" for n in range(count)], "attack_truth": attack,
                      "counts": {"unique_auth_attempts": count, "failed_auth_attempts": count,
                                 "distinct_failed_account_targets": 1}})
    artifact = {"schema_version": 1, "kind": "q2_credential_pattern_calibration", "source_schema_id": IAM_SCHEMA,
                "parameters": parameters, "acceptance": {"confidence": .95, "required_precision_lcb": .8,
                "max_fpr_ucb": .2, "min_positive_validation_cases": 20, "min_negative_validation_cases": 20},
                "cases": cases}
    if change:
        change(artifact)
    path = Path(root)/"calibration.json"
    raw = json.dumps(artifact, allow_nan=True).encode()
    path.write_bytes(raw)
    policy["calibration_artifact_sha256"] = hashlib.sha256(raw).hexdigest()
    return load_q2_calibration(path, value), path


def iam_fixture(root, value, *, count=8, result="failure", binding=True, duplicate=False, conflict=False):
    import test_measured_windows as measured
    root = Path(root).resolve()/"capture"
    measured.fixture(root)
    manifest = json.loads((root/"manifest.json").read_text())
    session = str(uuid.uuid4())
    iam, bindings = [], []
    for index in range(count):
        request = str(uuid.uuid4())
        when = 100.25+index/1000
        iam.append({"timestamp": when, "sensor_id": "internal-api", "request_id": request,
                    "session_id": session, "principal_id": "attempted_alice", "operation": "auth_attempt", "result": result})
        bindings.append({"verified": True, "authority": "application", "namespace": "lab.test",
                         "valid_from_epoch": when, "valid_until_epoch": when+.001,
                         "selector": {"sensor_id": "internal-api", "request_id": request},
                         "entity_kind": "server_session", "issuer_sensor_id": "internal-api", "server_session_id": session})
    if duplicate:
        iam.append(copy.deepcopy(iam[-1]))
    if conflict:
        iam.append({**iam[-1], "result": "success" if result == "failure" else "failure"})
    for name, rows in (("iam-observations.jsonl", iam), ("api-bindings.jsonl", bindings if binding else [])):
        raw = b"".join((json.dumps(row)+"\n").encode() for row in rows)
        (root/measured.capture.FILES[name]/name).write_bytes(raw)
        _, metadata = measured.capture.complete_prefix(name, raw)
        manifest["files"][name].update(metadata)
        manifest["files"][name]["source_stat"].update(size_at_open=len(raw), size_after_read=len(raw))
    raw = (json.dumps(manifest, indent=2)+"\n").encode()
    (root/"manifest.json").write_bytes(raw)
    snapshot = load_q2_iam_snapshot(root, hashlib.sha256(raw).hexdigest(), value)
    facts = list(snapshot.facts)
    row_facts = facts if binding else facts[:1]
    row = {"family_id": facts[0]["family_id"], "window_index": 2, "clock_domain": "run_relative",
           "window_seconds": 1., "window_start_s": 2., "window_end_s": 3.,
           "events": [{key: fact[key] for key in ("event_id", "source", "operation", "result", "object_id",
                                                  "session_id", "target", "occurred_s", "received_s")} for fact in row_facts],
           "correlation": {"entity_verified": True, "ambiguous": False, "basis": "verified_server_session"}}
    return snapshot, row, root


class Q2PositiveSupportTests(unittest.TestCase):
    def test_validated_pinned_iam_pattern_can_support_but_never_assign_q2(self):
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            snapshot, row, _ = iam_fixture(directory, value)
            calibration, _ = calibration_fixture(directory, value)
            original = copy.deepcopy(row)
            output = assess_applicability(row, 2, value, q2_evidence=snapshot, q2_calibration=calibration)
            self.assertTrue(output["applicable"])
            support = output["q2_support"]
            self.assertTrue(support["credential_diagnostics"]["pattern_match"])
            self.assertEqual(len(support["evidence_refs"]), 8)
            self.assertNotIn("predicted_state", support)
            self.assertNotIn("attempted_alice", json.dumps(support))
            self.assertEqual(row, original)
            self.assertEqual(admit_q2_iam_windows([row], value, snapshot)["admitted_unique_iam_observations"], 8)
            self.assertAlmostEqual(calibration.summary["precision_wilson_lcb"], .8388748419)
            self.assertAlmostEqual(calibration.summary["fpr_wilson_ucb"], .1611251581)

    def test_uncalibrated_pattern_match_is_measurable_and_never_positive(self):
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            snapshot, row, _ = iam_fixture(directory, value)
            result = assess_q2_support(row, 2, value, evidence=snapshot)
            self.assertTrue(result["credential_diagnostics"]["pattern_match"])
            self.assertFalse(result["applicable"])
            self.assertIn("q2_credential_pattern_uncalibrated", result["reasons"])
            self.assertFalse(result["credential_diagnostics"]["counts_authorize_state"])

    def test_normal_login_single_error_waf_status_and_missing_current_anchor_refuse(self):
        for count, outcome in ((1, "success"), (1, "failure"), (8, "success")):
            with self.subTest(count=count, outcome=outcome), tempfile.TemporaryDirectory() as directory:
                value = positive_profile()
                snapshot, row, _ = iam_fixture(directory, value, count=count, result=outcome)
                calibration, _ = calibration_fixture(directory, value)
                self.assertFalse(assess_q2_support(row, 2, value, evidence=snapshot, calibration=calibration)["applicable"])
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            snapshot, row, _ = iam_fixture(directory, value)
            calibration, _ = calibration_fixture(directory, value)
            row["events"] = [auth(source="waf", operation="security_alert", result="denied", status=403,
                                  instant=.3, received=2.1)]
            result = assess_q2_support(row, 2, value, evidence=snapshot, calibration=calibration)
            self.assertFalse(result["applicable"])
            self.assertIn("missing_q2_current_verified_failed_attempt", result["reasons"])

    def test_forged_unknown_retimed_cross_entity_iam_and_flags_cannot_enter(self):
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            snapshot, row, _ = iam_fixture(directory, value)
            for key, content in (("result", "success"), ("event_id", "not-enrolled"), ("source", "http"),
                                 ("operation", "http_request"),
                                 ("object_id", "different_account"), ("received_s", 1.9), ("session_id", "forged-session")):
                bad = copy.deepcopy(row)
                bad["events"][0][key] = content
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "q2_iam_admission"):
                    admit_q2_iam_windows([bad], value, snapshot)
            bad = copy.deepcopy(row);bad["family_id"] = "principal-attempted_alice"
            with self.assertRaisesRegex(ValueError, "entity_or_clock"):
                admit_q2_iam_windows([bad], value, snapshot)
            with self.assertRaises(ValueError):
                assess_q2_support(row, 2, value, evidence={"verified": True})
            with self.assertRaises(ValueError):
                assess_q2_support(row, 2, value, evidence=snapshot, calibration={"accepted": True})
            with self.assertRaises(ValueError):
                Q2IAMSnapshot([], "a", "b", "c", 0.)

    def test_stable_dedup_conflict_and_unbound_failed_account(self):
        for binding, duplicate in ((True, True), (False, False)):
            with self.subTest(binding=binding), tempfile.TemporaryDirectory() as directory:
                value = positive_profile()
                snapshot, row, _ = iam_fixture(directory, value, binding=binding, duplicate=duplicate)
                calibration, _ = calibration_fixture(directory, value)
                result = assess_q2_support(row, 2, value, evidence=snapshot, calibration=calibration)
                self.assertEqual(result["applicable"], binding)
                if binding:
                    self.assertEqual(result["credential_diagnostics"]["failed_auth_attempts"], 8)
                else:
                    self.assertFalse(any(fact["correlation_verified"] for fact in snapshot.facts))
        with tempfile.TemporaryDirectory() as directory, self.assertRaisesRegex(ValueError, "conflicting stable request"):
            iam_fixture(directory, positive_profile(), conflict=True)

    def test_rejected_validation_and_eval_overlap_never_authorize_pattern(self):
        for overlap in (False, True):
            with self.subTest(overlap=overlap), tempfile.TemporaryDirectory() as directory:
                value = positive_profile()
                snapshot, row, _ = iam_fixture(directory, value)
                def change(artifact):
                    if overlap:
                        artifact["cases"][0]["source_run_id"] = snapshot.source_run_id
                    else:
                        artifact["acceptance"]["required_precision_lcb"] = .99
                calibration, _ = calibration_fixture(directory, value, change=change)
                result = assess_q2_support(row, 2, value, evidence=snapshot, calibration=calibration)
                self.assertTrue(result["credential_diagnostics"]["pattern_match"])
                self.assertFalse(result["applicable"])
                self.assertIn("q2_calibration_evaluation_overlap" if overlap else "q2_calibration_acceptance_not_met", result["reasons"])

    def test_future_receipt_or_expired_current_anchor_cannot_authorize(self):
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            snapshot, row, _ = iam_fixture(directory, value)
            calibration, _ = calibration_fixture(directory, value)
            # Original batch receipt is immutable, even when occurred is old.
            early = copy.deepcopy(row)
            for event in early["events"]:
                event["received_s"] -= .1
            with self.assertRaisesRegex(ValueError, "time_mismatch"):
                assess_q2_support(early, 2, value, evidence=snapshot, calibration=calibration)
            stale = copy.deepcopy(row)
            stale["events"].append({"event_id": "later-http", "source": "http", "occurred_s": 65., "received_s": 65.})
            output = assess_q2_support(stale, 2, value, evidence=snapshot, calibration=calibration)
            self.assertFalse(output["applicable"])
            self.assertIn("missing_q2_current_verified_failed_attempt", output["reasons"])

    def test_artifact_conflicts_tamper_parameters_nonfinite_and_missing_pin_refuse(self):
        changes = [lambda a: a["cases"][1].update(source_run_id=a["cases"][0]["source_run_id"]),
                   lambda a: a["cases"][1].update(event_ids=a["cases"][0]["event_ids"]),
                   lambda a: a["parameters"].update(min_unique_failed_attempts=2),
                   lambda a: a["acceptance"].update(confidence=float("nan")),
                   lambda a: a.update(calibrated=True)]
        for change in changes:
            with tempfile.TemporaryDirectory() as directory, self.assertRaises(ValueError):
                calibration_fixture(directory, positive_profile(), change=change)
        with tempfile.TemporaryDirectory() as directory:
            value = positive_profile()
            _, path = calibration_fixture(directory, value)
            path.write_bytes(path.read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError, "checksum"):
                load_q2_calibration(path, value)
            value["q2_support_contract"]["calibration_artifact_sha256"] = None
            with self.assertRaisesRegex(ValueError, "independent SHA256"):
                load_q2_calibration(path, value)


if __name__ == "__main__":unittest.main()
