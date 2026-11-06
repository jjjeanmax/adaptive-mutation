"""Scheduler software properties, not source-authentication or accuracy evidence.

These fixtures replace only the protected-admission boundary. Real protected
source construction is tested separately by the V3 provider's integration.
"""
import copy
from dataclasses import replace
from pathlib import Path
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "deployment" / "corporate-services-v3"))
import causal_windows_v3 as windows


class FixtureAdmission:
    def __init__(self, record):self.record = copy.deepcopy(record)
    def authorized_record(self):return copy.deepcopy(self.record)


class FixtureAPIAdmission(FixtureAdmission):
    pass


class FixtureDelegatedAdmission(FixtureAdmission):
    pass


def fixture(sequence=1, **changes):
    value = {"schema_version": 3, "kind": "native_proof_complete_event_v3",
             "run_id": "controlled-run", "admission_mode": "offline_replay",
             "record_type": "activity", "event_id": "event-" + str(sequence),
             "public_entity_id": "observable-child-entity", "server_session_id": "real-child-SID",
             "target_scope_id": "INTERNAL", "reference_clock_id": "reference",
             "run_origin_epoch": 100., "admission_stream_id": "provider-stream",
             "admission_sequence": sequence, "occurred_epoch": 100.1,
             "occurred_interval_lower_epoch": 100.09, "occurred_interval_upper_epoch": 100.11,
             "raw_receipt_epoch": 100.2, "proof_complete_epoch": 100.3,
             "admitted_at_epoch": 100.3,
             "source_epoch": {"asset_id": "INTERNAL", "boot_id": "boot", "producer_id": "producer"},
             "origin_attribution": {"status": "unresolved", "physical_agent_proved": False},
             "payload": {"native_fact": {"kind": "real_observed_peer_inventory"}}}
    value.update(changes)
    return FixtureAdmission(value)


class CausalWindowTests(unittest.TestCase):
    def setUp(self):
        # This tests the real exact-type boundary against a software-only class,
        # without inventing a cryptographically admitted empirical observation.
        self.stub = patch.dict(sys.modules, {
            "asof_proof_admission_v3": SimpleNamespace(AdmittedNativeEventV3=FixtureAdmission),
            "api_capture_admission_v3": SimpleNamespace(AdmittedAPIEventV3=FixtureAPIAdmission),
            "evidence_v3": SimpleNamespace(AdmittedNativeDelegatedEventV3=FixtureDelegatedAdmission,
                __file__=str(Path(__file__).resolve().parents[1] / "deployment/native-state-sensor-v3/evidence_v3.py"))})
        self.stub.start();self.addCleanup(self.stub.stop)

    def scheduler(self, **options):
        return windows.CausalAdmissionWindowsV3(run_id="controlled-run", run_origin_epoch=100., reference_clock_id="reference", **options)

    def test_bare_claimed_provenance_is_not_a_protected_admission(self):
        with self.assertRaisesRegex(ValueError, "protected"):
            self.scheduler().ingest(fixture().authorized_record(), pipeline_observed_epoch=100.5)

    def test_late_old_event_never_rebuilds_an_emitted_occurrence_window(self):
        stream = self.scheduler()
        stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        first = stream.advance(reference_epoch=102.)[0]
        frozen = first.as_record()
        late = fixture(2, occurred_epoch=100.2, occurred_interval_lower_epoch=100.19,
                       occurred_interval_upper_epoch=100.21, raw_receipt_epoch=104.1,
                       proof_complete_epoch=104.3, admitted_at_epoch=104.3)
        stream.ingest(late, pipeline_observed_epoch=104.4)
        second = stream.advance(reference_epoch=106.)[0].as_record()
        self.assertEqual(first.as_record(), frozen)
        self.assertEqual(frozen["activity_count"], 1)
        self.assertEqual(second["window_index"], 2)
        self.assertNotEqual(second["window_id"], frozen["window_id"])
        self.assertEqual(second["activity"][0]["admission"]["occurred_epoch"], 100.2)
        self.assertAlmostEqual(second["activity_age_at_scheduled_decision_s"]["event-2"]["point_s"], 5.8)

    def test_pipeline_delivery_time_is_separate_from_first_proof_availability(self):
        stream = self.scheduler()
        stream.ingest(fixture(proof_complete_epoch=101., admitted_at_epoch=101.4),
                      pipeline_observed_epoch=104.4)
        self.assertEqual(stream.advance(reference_epoch=104.5), ())
        row = stream.advance(reference_epoch=106.)[0].as_record()
        self.assertEqual(row["window_index"], 2)
        self.assertEqual(row["activity"][0]["admission"]["proof_complete_epoch"], 101.)
        self.assertAlmostEqual(row["activity"][0]["pipeline_queue_delay_s"], 3.)

    def test_late_lineage_is_context_only_and_child_sid_is_unchanged(self):
        stream = self.scheduler();stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        first = stream.advance(reference_epoch=102.)[0].as_record()
        update = fixture(2, event_id="lineage-event-1", record_type="lineage_update",
                         raw_receipt_epoch=104.1, proof_complete_epoch=104.2, admitted_at_epoch=104.3,
                         payload={"subject_event_id": "event-1", "origin_proof_refs": ["actual-parent-proof"]},
                         origin_attribution={"status": "public_parent_link_verified", "origin_server_session_id": "parent-SID"})
        stream.ingest(update, pipeline_observed_epoch=104.4)
        later = stream.advance(reference_epoch=106.)[0].as_record()
        self.assertEqual(later["kind"], windows.CONTEXT_KIND)
        self.assertFalse(later["state_decision_requested"])
        self.assertEqual(later["activity_count"], 0)
        self.assertEqual(later["context_update_count"], 1)
        self.assertFalse(later["healthy_idle_proved"])
        self.assertEqual(later["server_session_id"], "real-child-SID")
        self.assertEqual(first["activity"][0]["admission"]["origin_attribution"]["status"], "unresolved")

    def test_metadata_cannot_smuggle_another_activity(self):
        with self.assertRaisesRegex(ValueError, "duplicate"):
            self.scheduler().ingest(fixture(record_type="lineage_update"), pipeline_observed_epoch=100.5)

    def test_decimal_boundary_and_large_epoch_do_not_move_point_to_previous_tick(self):
        origin = 1793900000.
        stream = windows.CausalAdmissionWindowsV3(run_id="controlled-run", run_origin_epoch=origin,
                    reference_clock_id="reference", window_seconds=.2)
        event = fixture(run_origin_epoch=origin, occurred_epoch=origin+.1,
                        occurred_interval_lower_epoch=origin+.09, occurred_interval_upper_epoch=origin+.11,
                        raw_receipt_epoch=origin+.2, proof_complete_epoch=origin+.3, admitted_at_epoch=origin+.3)
        response = stream.ingest(event, pipeline_observed_epoch=origin+.6)
        self.assertEqual(response["window_index"], 3)
        self.assertEqual(stream.advance(reference_epoch=origin+.6), ())
        self.assertEqual(stream.advance(reference_epoch=origin+.8)[0].as_record()["window_index"], 3)

    def test_late_timer_reports_stale_state_time_and_emission_lag(self):
        stream = self.scheduler();stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        row = stream.advance(reference_epoch=105.)[0].as_record()
        self.assertEqual(row["state_asof_epoch"], 102.)
        self.assertEqual(row["emitted_at_epoch"], 105.)
        self.assertEqual(row["emission_lag_s"], 3.)

    def test_no_events_never_creates_a_normal_or_healthy_idle_sample(self):
        stream = self.scheduler()
        self.assertEqual(stream.advance(reference_epoch=1000.), ())
        self.assertFalse(stream.diagnostics()["healthy_idle_proved"])

    def test_backdated_callback_and_future_proof_are_refused(self):
        stream = self.scheduler();stream.advance(reference_epoch=102.)
        response = stream.ingest(fixture(), pipeline_observed_epoch=101.)
        self.assertFalse(response["accepted"])
        self.assertIn("backdate", response["reason"])
        self.assertEqual(stream.diagnostics()["buffered_admissions"], 0)
        with self.assertRaisesRegex(ValueError, "chronology"):
            stream.ingest(fixture(proof_complete_epoch=104., admitted_at_epoch=104.), pipeline_observed_epoch=103.)

    def test_replay_after_closure_is_rejected_without_unbounded_event_id_history(self):
        stream = self.scheduler();event = fixture()
        stream.ingest(event, pipeline_observed_epoch=100.5);stream.advance(reference_epoch=102.)
        response = stream.ingest(event, pipeline_observed_epoch=103.)
        self.assertFalse(response["accepted"])
        self.assertIn("sequence", response["reason"])
        self.assertEqual(stream.diagnostics()["buffered_admissions"], 0)
        self.assertEqual(stream.diagnostics()["admission_streams"], 1)
        # Even a refused callback advanced the independently observed clock.
        response = stream.ingest(fixture(2), pipeline_observed_epoch=102.5)
        self.assertFalse(response["accepted"])
        self.assertIn("backdate", response["reason"])

    def test_overload_is_explicit_and_later_sequence_gap_is_not_idle(self):
        stream = self.scheduler(max_buffered_admissions=1)
        self.assertTrue(stream.ingest(fixture(), pipeline_observed_epoch=100.5)["accepted"])
        rejected = stream.ingest(fixture(2), pipeline_observed_epoch=101.)
        self.assertFalse(rejected["accepted"])
        self.assertEqual(stream.diagnostics()["buffered_admissions"], 1)
        stream.advance(reference_epoch=102.)
        self.assertTrue(stream.ingest(fixture(3), pipeline_observed_epoch=102.5)["accepted"])
        row = stream.advance(reference_epoch=104.)[0].as_record()
        self.assertEqual(row["unobserved_prior_stream_admissions"], 1)
        self.assertFalse(row["healthy_idle_proved"])

    def test_entity_slots_are_released_but_stream_replay_checkpoint_is_retained(self):
        stream = self.scheduler(max_active_entities=1, max_admission_streams=1)
        stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        rejected = stream.ingest(fixture(2, public_entity_id="other"), pipeline_observed_epoch=101.)
        self.assertFalse(rejected["accepted"])
        stream.advance(reference_epoch=102.)
        self.assertTrue(stream.ingest(fixture(3, public_entity_id="other"), pipeline_observed_epoch=102.5)["accepted"])
        stream.advance(reference_epoch=104.)
        rejected = stream.ingest(fixture(1, admission_stream_id="new-stream"), pipeline_observed_epoch=104.5)
        self.assertFalse(rejected["accepted"])
        self.assertEqual(stream.diagnostics()["active_entities"], 0)
        self.assertEqual(stream.diagnostics()["admission_streams"], 1)

    def test_clock_namespace_and_immutable_seal(self):
        stream = self.scheduler()
        with self.assertRaisesRegex(ValueError, "clock"):
            stream.ingest(fixture(reference_clock_id="another"), pipeline_observed_epoch=100.5)
        stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        row = stream.advance(reference_epoch=102.)[0]
        copy_out = row.as_record();copy_out["activity"].clear()
        self.assertEqual(row.as_record()["activity_count"], 1)
        self.assertEqual(len(row.as_record()["activity"]), 1)
        with self.assertRaisesRegex(ValueError, "immutable"):
            replace(row, _raw=b"{}").as_record()

    def test_new_observer_cannot_replay_same_real_source_epoch_after_closure(self):
        stream = self.scheduler();stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        stream.advance(reference_epoch=102.)
        replay = fixture(1, admission_stream_id="another-observer")
        result = stream.ingest(replay, pipeline_observed_epoch=102.5)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["reason"], "observer_stream_replaced_existing_source_epoch")
        self.assertEqual(stream.advance(reference_epoch=104.), ())
        self.assertEqual(stream.diagnostics()["bound_source_epochs"], 1)

    def test_real_new_source_epoch_can_enter_without_silently_evicting_old_checkpoint(self):
        stream = self.scheduler(max_source_epochs=2)
        stream.ingest(fixture(), pipeline_observed_epoch=100.5);stream.advance(reference_epoch=102.)
        second = fixture(1, event_id="new-source-event", admission_stream_id="second-observer",
                         source_epoch={"asset_id":"INTERNAL", "boot_id":"new-boot", "producer_id":"new-producer"})
        self.assertTrue(stream.ingest(second, pipeline_observed_epoch=102.5)["accepted"])
        stream.advance(reference_epoch=104.)
        third = fixture(1, admission_stream_id="third-observer",
                        source_epoch={"asset_id":"INTERNAL", "boot_id":"third-boot", "producer_id":"third-producer"})
        self.assertFalse(stream.ingest(third, pipeline_observed_epoch=104.5)["accepted"])
        self.assertEqual(stream.diagnostics()["bound_source_epochs"], 2)
        self.assertFalse(stream.ingest(fixture(), pipeline_observed_epoch=104.6)["accepted"])

    def test_other_run_same_clock_origin_and_relabelled_mode_are_rejected(self):
        stream = self.scheduler()
        with self.assertRaisesRegex(ValueError, "run"):
            stream.ingest(fixture(run_id="other-run"), pipeline_observed_epoch=100.5)
        with self.assertRaisesRegex(ValueError, "modes"):
            stream.ingest(fixture(admission_mode="live"), pipeline_observed_epoch=100.5)
        with self.assertRaisesRegex(ValueError, "durable"):
            self.scheduler(mode="live")

    def test_source_families_with_equal_opaque_strings_are_not_automatically_joined(self):
        stream = self.scheduler()
        native = fixture()
        api = fixture(1, event_id="api-event", admission_stream_id="api-observer",
                      kind="api_proof_complete_event_v3", payload={"api_fact":{"kind":"HTTP_response"}})
        with patch.object(windows, "_protected_record", lambda a:a.authorized_record()):
            stream.ingest(native, pipeline_observed_epoch=100.5)
            stream.ingest(api, pipeline_observed_epoch=100.6)
        rows = [r.as_record() for r in stream.advance(reference_epoch=102.)]
        self.assertEqual({r["source_family"] for r in rows}, {"native", "api"})
        self.assertEqual(len({r["window_id"] for r in rows}), 2)
        self.assertTrue(all(r["activity_count"] == 1 for r in rows))

    def test_equal_sid_after_a_real_source_restart_is_not_session_continuity(self):
        stream = self.scheduler();stream.ingest(fixture(), pipeline_observed_epoch=100.5)
        restarted = fixture(1, event_id="after-restart", admission_stream_id="new-observer",
                            source_epoch={"asset_id":"INTERNAL", "boot_id":"new-boot", "producer_id":"new-producer"})
        self.assertTrue(stream.ingest(restarted, pipeline_observed_epoch=100.6)["accepted"])
        rows = [r.as_record() for r in stream.advance(reference_epoch=102.)]
        self.assertEqual(len(rows), 2)
        self.assertEqual({r["server_session_id"] for r in rows}, {"real-child-SID"})
        self.assertEqual(len({r["window_id"] for r in rows}), 2)
        self.assertEqual({r["session_source_epoch"]["boot_id"] for r in rows}, {"boot", "new-boot"})
        self.assertTrue(all(r["activity_count"] == 1 for r in rows))

    def test_API_authority_is_accepted_without_native_provenance(self):
        record = fixture(kind="api_proof_complete_event_v3", payload={"api_fact":{"kind":"computed_HTTP_result"}}).authorized_record()
        event = FixtureAPIAdmission(record)
        stream = self.scheduler()
        self.assertTrue(stream.ingest(event, pipeline_observed_epoch=100.5)["accepted"])
        result = stream.advance(reference_epoch=102.)[0].as_record()
        self.assertEqual(result["source_family"], "api")
        self.assertIn("api_fact", result["activity"][0]["admission"]["payload"])
        self.assertNotIn("native_fact", result["activity"][0]["admission"]["payload"])

    def test_exact_authority_cannot_assert_a_different_source_family(self):
        record = fixture().authorized_record()
        with self.assertRaisesRegex(ValueError, "source family"):
            self.scheduler().ingest(FixtureAPIAdmission(record), pipeline_observed_epoch=100.5)
        record["kind"] = "api_proof_complete_event_v3"
        with self.assertRaisesRegex(ValueError, "source family"):
            self.scheduler().ingest(FixtureAdmission(record), pipeline_observed_epoch=100.5)

    def test_equal_opaque_event_ids_from_different_source_families_do_not_collide(self):
        stream = self.scheduler()
        native = fixture()
        api = FixtureAPIAdmission(fixture(kind="api_proof_complete_event_v3",
            admission_stream_id="API-stream", payload={"api_fact":{"kind":"computed_HTTP_result"}}).authorized_record())
        self.assertTrue(stream.ingest(native, pipeline_observed_epoch=100.5)["accepted"])
        self.assertTrue(stream.ingest(api, pipeline_observed_epoch=100.6)["accepted"])
        self.assertEqual(len(stream.advance(reference_epoch=102.)), 2)
        self.assertEqual(stream.diagnostics()["buffered_admissions"], 0)

    def test_schema_version_float_is_not_an_integer_version(self):
        with self.assertRaisesRegex(ValueError, "schema"):
            self.scheduler().ingest(fixture(schema_version=3.0), pipeline_observed_epoch=100.5)

    def test_new_delegated_source_is_a_separate_family_with_its_own_authority(self):
        stream = self.scheduler()
        old = fixture()
        delegated = FixtureDelegatedAdmission(fixture(kind="native_delegated_positive_proof_complete_event_v3a",
            admission_stream_id="delegated-stream").authorized_record())
        self.assertTrue(stream.ingest(old, pipeline_observed_epoch=100.5)["accepted"])
        self.assertTrue(stream.ingest(delegated, pipeline_observed_epoch=100.6)["accepted"])
        rows = [item.as_record() for item in stream.advance(reference_epoch=102.)]
        self.assertEqual({row["source_family"] for row in rows}, {"native", "native_delegated"})
        self.assertEqual(len({row["window_id"] for row in rows}), 2)
        with self.assertRaisesRegex(ValueError, "source family"):
            self.scheduler().ingest(FixtureAdmission(delegated.authorized_record()), pipeline_observed_epoch=100.5)

    def test_delegated_module_at_another_path_cannot_supply_the_authority(self):
        event = FixtureDelegatedAdmission(fixture(kind="native_delegated_positive_proof_complete_event_v3a").authorized_record())
        with patch.dict(sys.modules, {"evidence_v3": SimpleNamespace(
            AdmittedNativeDelegatedEventV3=FixtureDelegatedAdmission,
            __file__=str(Path(__file__).resolve().parents[1] / "deployment/corporate-services-v3/evidence_v3.py"))}):
            with self.assertRaisesRegex(ValueError, "protected"):
                self.scheduler().ingest(event, pipeline_observed_epoch=100.5)


if __name__ == "__main__":unittest.main()
