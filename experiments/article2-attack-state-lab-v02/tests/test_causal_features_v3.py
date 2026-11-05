"""Causal feature semantics, not fitted models, live telemetry or accuracy.

Actual-source tests traverse the pinned API app/signed registry and the native
signed/kernel-proof software fixtures. Separate structural tests replace only
the source boundary to exercise sparse statistics and opaque identity epochs;
their sealed windows are not empirical source-attestation evidence.
"""
import copy
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(Path(__file__).resolve().parent))
sys.path.insert(0, str(LAB / "deployment/corporate-services-v3"))
import test_api_capture_admission_v3 as api_fixture
import test_asof_proof_admission_v3 as native_fixture
import test_native_v3_proof as delegated_fixture
import api_capture_admission_v3 as api
import causal_windows_v3 as windows
import causal_features_v3 as features
import evidence_v3 as delegated


def structural_window(*, family="api", observed=100.5, events=1, start=100.1, step=.01,
                      run_id="run", clock="clock", boot="boot", producer="producer", sid="SID",
                      scope="DMZ.API", event_prefix="event", routes=None, context=None, context_only=False):
    """Software-only substitute source ingress; the actual scheduler seals it."""
    scheduler = windows.CausalAdmissionWindowsV3(run_id=run_id, run_origin_epoch=100.,
        reference_clock_id=clock, window_seconds=2.)
    for index in range(events):
        occurred = start + index*step;event_id = event_prefix + str(index)
        source_epoch = {"asset_id":"INTERNAL", "boot_id":boot, "producer_id":producer}
        if family == "api":
            fact = {"event_id":event_id, "session_id":sid, "source":"http", "asset_id":scope,
                "occurred_epoch":occurred, "operation":"http_request", "target":scope,
                "method":"GET", "route":routes[index] if routes else "/api/items/1", "status":200,
                "authentication":None, "latency_ms":2., "bytes":50,
                "response_delivery_proved":False, "status_semantics":"computed_application_result",
                "bytes_semantics":"computed_application_body_size", "private_role":"forbidden-role"}
            payload = {"api_fact":None if context_only else fact,
                "api_source_proof":{"assessment":{"http":context or {"status":"unavailable", "source_context":{}}}}}
        else:
            fact = {"event_id":event_id, "session_id":sid, "source":"endpoint", "asset_id":scope,
                "occurred_epoch":occurred, "operation":"discovery_action", "result":"success",
                "process_ref":"private-PID-not-a-feature"}
            payload = {"native_fact":None if context_only else fact, "transport_assessment":context}
        admission = {"schema_version":3, "kind": "api_proof_complete_event_v3" if family == "api" else "native_proof_complete_event_v3",
            "admission_mode":"offline_replay", "record_type":"lineage_update" if context_only else "activity",
            "event_id":event_id, "public_entity_id":"public-entity", "server_session_id":sid,
            "target_scope_id":scope, "source_epoch":source_epoch, "run_id":run_id, "reference_clock_id":clock,
            "run_origin_epoch":100., "admission_stream_id":family+"-stream", "admission_sequence":index+1,
            "occurred_epoch":occurred, "occurred_interval_lower_epoch":occurred-.001,
            "occurred_interval_upper_epoch":occurred+.001, "raw_receipt_epoch":observed-.2,
            "proof_complete_epoch":observed-.1, "admitted_at_epoch":observed-.05, "payload":payload}
        with patch.object(windows, "_protected_record", lambda value:copy.deepcopy(value)):
            scheduler.ingest(admission, pipeline_observed_epoch=observed)
    end = 100. + (int((observed-100.)//2.)+1)*2.
    return scheduler.advance(reference_epoch=end)[0]


class StructuralFeatureV3Tests(unittest.TestCase):
    def test_exact_sealed_window_required_and_output_is_immutable(self):
        projector = features.CausalFeatureProjectorV3()
        window = structural_window()
        with self.assertRaisesRegex(features.FeatureProjectionError, "exact_sealed"):
            projector.project(window.as_record())
        with self.assertRaisesRegex(features.FeatureProjectionError, "sealed_feature_factory"):
            features.CausalFeaturesV3({"claimed":"safe"})
        result = projector.project(window)
        original = result.authorized_record()
        self.assertEqual(features.CausalFeatureProjectorV3().project(window).authorized_record(), original)
        changed = result.authorized_record();changed["numeric_features"]["event_count"] = 500
        self.assertEqual(result.authorized_record(), original)
        with self.assertRaises(AttributeError):result.anything = 1

    def test_n1_n2_counts_and_diversity_valid_but_distributions_are_missing(self):
        for n in (1, 2):
            with self.subTest(n=n):
                row = features.CausalFeatureProjectorV3().project(structural_window(events=n)).authorized_record()
                values, masks = row["numeric_features"], row["availability"]
                self.assertEqual(values["event_count"], n)
                self.assertEqual(values["observed_density_per_s"], n/2.)
                self.assertEqual(values["observed_route_diversity"], 1.)
                self.assertEqual(values["observed_object_diversity"], 1.)
                for field in ("method_entropy_bits", "route_entropy_bits", "status_entropy_bits",
                              "operation_entropy_bits", "inter_event_gap_mean_s", "inter_event_gap_cv"):
                    self.assertIsNone(values[field]);self.assertEqual(masks[field], 0.)
                self.assertIsNone(values["source_allowlisted_fraction"])
                self.assertEqual(values["source_context_available_fraction"], 0.)
                self.assertFalse(row["operational"]["model_applicable"])

    def test_minimum_three_fixed_density_and_original_gap_statistics(self):
        row = features.CausalFeatureProjectorV3().project(structural_window(events=3, step=.01,
            routes=["/api/items/1", "/api/items/2", "/api/items/3"])).authorized_record()
        value = row["numeric_features"]
        self.assertEqual(value["observed_density_per_s"], 1.5)
        self.assertAlmostEqual(value["inter_event_gap_mean_s"], .01)
        self.assertAlmostEqual(value["route_entropy_bits"], 1.584962500721156)
        self.assertEqual(value["observed_object_diversity"], 3.)
        self.assertIsNone(value["train_new_route_fraction"])
        self.assertIsNone(value["anomaly_score"])
        self.assertNotIn("forbidden-role", json.dumps(row))

    def test_zero_gap_mean_has_missing_cv_instead_of_epsilon_confidence(self):
        row = features.CausalFeatureProjectorV3().project(structural_window(events=3, step=0)).authorized_record()
        self.assertEqual(row["numeric_features"]["inter_event_gap_mean_s"], 0.)
        self.assertIsNone(row["numeric_features"]["inter_event_gap_cv"])

    def test_history_counts_only_actual_positive_observations_and_expires_without_idle(self):
        projector = features.CausalFeatureProjectorV3(short_horizon_s=2., long_horizon_s=4.)
        initial = projector.project(structural_window()).authorized_record()
        self.assertEqual(initial["numeric_features"]["long_event_count"], 1.)
        later = projector.project(structural_window(observed=104.5, start=100.2,
            event_prefix="late")).authorized_record()
        self.assertEqual(later["numeric_features"]["event_count"], 1.)
        self.assertEqual(later["numeric_features"]["long_event_count"], 0.)
        self.assertEqual(later["timing"]["event_times"][0]["occurred_epoch"], 100.2)
        self.assertEqual(later["timing"]["scheduled_decision_epoch"], 106.)
        self.assertFalse(later["quality"]["healthy_idle_proved"])
        self.assertFalse(later["operational"]["freshness_policy_applied"])

    def test_full_epoch_run_clock_and_source_family_prevent_accidental_history_join(self):
        for change in ({"boot":"new-boot"}, {"producer":"new-producer"}, {"run_id":"new-run"},
                       {"clock":"new-clock"}, {"family":"native"}, {"sid":"new-SID"}, {"scope":"new-scope"}):
            with self.subTest(change=change):
                projector = features.CausalFeatureProjectorV3()
                projector.project(structural_window())
                next_row = projector.project(structural_window(observed=102.5, start=102.1,
                    event_prefix="next", **change)).authorized_record()
                self.assertEqual(next_row["numeric_features"]["long_prior_event_count"], 0.)
        projector = features.CausalFeatureProjectorV3();projector.project(structural_window())
        same = projector.project(structural_window(observed=102.5, start=102.1, event_prefix="next")).authorized_record()
        self.assertEqual(same["numeric_features"]["long_prior_event_count"], 1.)
        self.assertEqual(same["numeric_features"]["long_event_count"], 2.)

    def test_context_only_lineage_updates_never_create_samples_or_history_actions(self):
        projector = features.CausalFeatureProjectorV3()
        self.assertIsNone(projector.project(structural_window(family="native", context_only=True)))
        self.assertEqual(projector.diagnostics()["retained_positive_events"], 0)
        self.assertEqual(projector.diagnostics()["retained_original_event_ids"], 0)

    def test_entity_and_per_entity_caps_refuse_without_silent_history_reuse(self):
        projector = features.CausalFeatureProjectorV3(max_entities=1)
        first = projector.project(structural_window()).authorized_record()
        with self.assertRaisesRegex(features.FeatureProjectionError, "entity_capacity"):
            projector.project(structural_window(observed=102.5, start=102.1, boot="new-boot", event_prefix="new"))
        self.assertEqual(projector.diagnostics()["entity_checkpoints"], 1)
        self.assertEqual(first["numeric_features"]["long_event_count"], 1.)
        projector = features.CausalFeatureProjectorV3(max_events_per_entity=1)
        projector.project(structural_window())
        with self.assertRaisesRegex(features.FeatureProjectionError, "per_entity_capacity"):
            projector.project(structural_window(observed=102.5, start=102.1, event_prefix="new"))
        self.assertEqual(projector.diagnostics()["retained_original_event_ids"], 1)

    def test_replay_capacity_and_clock_regression_are_explicit_and_preserve_outputs(self):
        projector = features.CausalFeatureProjectorV3(max_total_events=1)
        window = structural_window();row = projector.project(window);frozen = row.authorized_record()
        with self.assertRaisesRegex(features.FeatureProjectionError, "replayed"):
            projector.project(window)
        with self.assertRaisesRegex(features.FeatureProjectionError, "capacity"):
            projector.project(structural_window(observed=102.5, start=102.1, event_prefix="new"))
        self.assertTrue(projector.diagnostics()["halted"])
        self.assertEqual(row.authorized_record(), frozen)
        projector = features.CausalFeatureProjectorV3()
        projector.project(structural_window(observed=102.5, start=102.1))
        with self.assertRaisesRegex(features.FeatureProjectionError, "clock_regression"):
            projector.project(structural_window(sid="other-SID", event_prefix="earlier"))

    def test_verified_context_flags_are_numeric_but_placeholder_VPN_device_values_are_not_promoted(self):
        known = {"status":"known", "principal_id":"private-principal-name", "source_context":{
            "identity_verified":True, "allowlisted":True, "approved_ticket_active":False,
            "scope_match":False, "window_valid":False, "corporate_vpn":False, "managed_device":False}}
        row = features.CausalFeatureProjectorV3().project(structural_window(context=known)).authorized_record()
        value = row["numeric_features"]
        self.assertEqual(value["source_identity_verified_fraction"], 1.)
        self.assertEqual(value["source_scope_match_fraction"], 0.)
        self.assertNotIn("source_managed_device_fraction", value)
        self.assertNotIn("source_corporate_vpn_fraction", value)
        self.assertNotIn("private-principal-name", json.dumps(row))


class ActualSourceFeatureV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        api_fixture.APICaptureAdmissionV3Tests.setUpClass()
        native_fixture.NativeAsOfProofV3Tests.setUpClass()
        delegated_fixture.NativeV3ProofTests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        delegated_fixture.NativeV3ProofTests.tearDownClass()
        native_fixture.NativeAsOfProofV3Tests.tearDownClass()
        api_fixture.APICaptureAdmissionV3Tests.tearDownClass()

    def api(self):
        value = api_fixture.APICaptureAdmissionV3Tests("runTest");value.setUp();self.addCleanup(value.doCleanups)
        return value

    @staticmethod
    def API_window(test):
        enrolled = test.enrollment()
        events = api.APIAsOfAdmissionV3(enrolled).ingest(test.batch(enrolled), admitted_at_epoch=106.)
        scheduler = windows.CausalAdmissionWindowsV3(run_id="fixture-run", run_origin_epoch=100., reference_clock_id="fixture-clock")
        for event in events:scheduler.ingest(event, pipeline_observed_epoch=106.1)
        return scheduler.advance(reference_epoch=108.)

    def test_actual_API_LDAP_subfact_counts_once_without_adding_a_transaction(self):
        test = self.api()
        login = test.fixture.login()
        test.fixture.request("/api/items", cookie=login["cookie"])
        test.fixture.request("/api/items/1", cookie=login["cookie"])
        row = features.CausalFeatureProjectorV3().project(self.API_window(test)[0]).authorized_record()
        value = row["numeric_features"]
        self.assertEqual(value["event_count"], 3.)
        self.assertEqual(value["http_request_count"], 3.)
        self.assertEqual(value["api_auth_attempt_count"], 1.)
        self.assertEqual(value["api_auth_success_count"], 1.)
        self.assertEqual(value["long_event_count"], 3.)
        self.assertIsNone(value["native_fact_count"])
        self.assertEqual(row["timing"]["event_times"][0]["received_s"], 6.)
        self.assertEqual(row["timing"]["event_times"][0]["raw_receipt_epoch"], 103.)
        self.assertEqual(row["timing"]["event_times"][0]["occurred_epoch"], 101.)
        self.assertEqual(row["timing"]["state_asof_epoch"], 108.)
        self.assertNotIn("fixture-correct", json.dumps(row))

    def test_actual_failed_API_login_is_one_observation_with_known_failed_subfact_and_unknown_context(self):
        test = self.api()
        test.fixture.request("/api/login", method="POST", body={"username":"qa_a", "password":"wrong"})
        row = features.CausalFeatureProjectorV3().project(self.API_window(test)[0]).authorized_record()
        value = row["numeric_features"]
        self.assertEqual(value["event_count"], 1.)
        self.assertEqual(value["api_auth_failure_count"], 1.)
        self.assertEqual(value["http_status_4xx_fraction"], 1.)
        self.assertIsNone(value["source_allowlisted_fraction"])
        self.assertEqual(row["availability"]["source_allowlisted_fraction"], 0.)
        self.assertIsNone(value["route_entropy_bits"])

    def test_actual_native_fact_counts_and_late_lineage_never_double_count_child(self):
        test = native_fixture.NativeAsOfProofV3Tests("runTest");test.setUp()
        enrolled = test.enrollment();observer = native_fixture.admission.NativeAsOfAdmission(enrolled)
        scheduler = windows.CausalAdmissionWindowsV3(run_id="independent-software-fixture-run",
            run_origin_epoch=native_fixture.T, reference_clock_id="fixture-clock")
        events = observer.ingest(test.batch("INTERNAL", enrolled, received=native_fixture.T+2), admitted_at_epoch=native_fixture.T+2)
        for event in events:scheduler.ingest(event, pipeline_observed_epoch=native_fixture.T+2.1)
        first = scheduler.advance(reference_epoch=native_fixture.T+4)[0]
        projector = features.CausalFeatureProjectorV3()
        proposal = projector.project(first);frozen = proposal.authorized_record();value = frozen["numeric_features"]
        self.assertEqual(value["event_count"], 4.)
        self.assertEqual(value["native_execution_context_count"], 1.)
        self.assertEqual(value["native_remote_authentication_count"], 1.)
        self.assertEqual(value["native_remote_session_open_count"], 1.)
        self.assertEqual(value["native_discovery_action_count"], 1.)
        self.assertIsNone(value["native_command_count"])
        self.assertIsNone(value["native_session_open_count"])
        self.assertIsNone(value["observed_route_diversity"])
        self.assertIsNone(value["observed_object_diversity"])
        late = observer.ingest(test.batch("DMZ", enrolled, received=native_fixture.T+5), admitted_at_epoch=native_fixture.T+5.1)
        for event in late:scheduler.ingest(event, pipeline_observed_epoch=native_fixture.T+5.2)
        later = scheduler.advance(reference_epoch=native_fixture.T+6)
        child_context = next(row for row in later if row.as_record()["server_session_id"] == "d"*64)
        self.assertIsNone(projector.project(child_context))
        self.assertEqual(proposal.authorized_record(), frozen)
        self.assertEqual(projector.diagnostics()["retained_original_event_ids"], 4)

    def test_actual_new_delegated_source_separates_local_remote_open_and_uses_own_transport(self):
        test = delegated_fixture.NativeV3ProofTests("runTest");test.setUp();self.addCleanup(test.doCleanups)
        enrolled = test.enrollment();events = delegated.NativeV3AsOfAdmission(enrolled).ingest(
            test.batch(), admitted_at_epoch=delegated_fixture.T+3.1)
        scheduler = windows.CausalAdmissionWindowsV3(run_id="software-fixture", run_origin_epoch=delegated_fixture.T-.2,
            reference_clock_id="fixture-clock")
        for event in events:
            self.assertIs(type(event), delegated.AdmittedNativeDelegatedEventV3)
            self.assertTrue(scheduler.ingest(event, pipeline_observed_epoch=delegated_fixture.T+3.2)["accepted"])
        source_windows = scheduler.advance(reference_epoch=delegated_fixture.T+4)
        projector = features.CausalFeatureProjectorV3()
        proposals = {window.as_record()["target_scope_id"]:projector.project(window).authorized_record()
                     for window in source_windows}
        self.assertEqual(set(proposals), {"DMZ", "INTERNAL"})
        parent, child = proposals["DMZ"], proposals["INTERNAL"]
        self.assertEqual(parent["identity"]["source_family"], "native_delegated")
        self.assertEqual(parent["source_admission_kind"], delegated.KIND)
        self.assertEqual(parent["numeric_features"]["native_session_open_count"], 1.)
        self.assertEqual(parent["numeric_features"]["native_remote_session_open_count"], 0.)
        self.assertEqual(child["numeric_features"]["native_session_open_count"], 0.)
        self.assertEqual(child["numeric_features"]["native_remote_session_open_count"], 1.)
        self.assertEqual(child["numeric_features"]["native_collection_action_count"], 1.)
        self.assertEqual(child["numeric_features"]["event_count"], 5.)
        self.assertEqual(child["numeric_features"]["long_event_count"], 5.)
        self.assertIsNone(child["numeric_features"]["native_command_count"])
        self.assertNotEqual(parent["identity"]["server_session_id"], child["identity"]["server_session_id"])
        self.assertEqual(child["numeric_features"]["source_context_available_fraction"], 1.)
        self.assertEqual(child["numeric_features"]["source_allowlisted_fraction"], 1.)
        self.assertFalse(child["operational"]["intent_or_physical_agent_proved"])
        child_window = next(window.as_record() for window in source_windows if window.as_record()["target_scope_id"] == "INTERNAL")
        self.assertEqual(child_window["context_update_count"], 1)
        self.assertEqual(projector.diagnostics()["retained_original_event_ids"], 9)


if __name__ == "__main__":unittest.main()
