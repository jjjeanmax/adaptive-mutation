"""Actual V3 API verifier -> admission -> scheduler software integration.

Registry signatures, request journal and public sessions are real test code;
the root OS custody and clock reports are artificial fixtures. These tests do
not attest a running host, measure live latency, or estimate state accuracy.
"""
import importlib.util
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(LAB / "deployment/corporate-services-v3"))
import api_capture_admission_v3 as api
from causal_windows_v3 import CausalAdmissionWindowsV3

_spec = importlib.util.spec_from_file_location("source_window_API_fixtures_v3",
    LAB / "tests/test_api_capture_admission_v3.py")
fixtures = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(fixtures)


class SourceWindowIntegrationV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.APICaptureAdmissionV3Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):fixtures.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.source = fixtures.APICaptureAdmissionV3Tests("runTest")
        self.source.setUp()
        self.addCleanup(self.source.doCleanups)

    def scheduler(self):
        return CausalAdmissionWindowsV3(run_id="fixture-run", run_origin_epoch=100.,
            reference_clock_id="fixture-clock")

    def test_real_API_sessions_rotate_without_retroactive_authentication(self):
        first = self.source.fixture.request()
        self.source.fixture.login(cookie=first["cookie"])
        enrollment = self.source.enrollment()
        events = api.APIAsOfAdmissionV3(enrollment).ingest(self.source.batch(enrollment),
            admitted_at_epoch=106.)
        stream = self.scheduler()
        for event in events:
            self.assertTrue(stream.ingest(event, pipeline_observed_epoch=106.1)["accepted"])
        rows = [item.as_record() for item in stream.advance(reference_epoch=108.)]
        self.assertEqual(len(rows), 2)
        self.assertEqual(len({row["server_session_id"] for row in rows}), 2)
        self.assertEqual({row["source_family"] for row in rows}, {"api"})
        self.assertEqual({row["target_scope_id"] for row in rows}, {"DMZ.API"})
        self.assertEqual({row["session_source_epoch"]["asset_id"] for row in rows}, {"INTERNAL"})
        facts = [row["activity"][0]["admission"] for row in rows]
        self.assertEqual(sum(item["origin_attribution"]["authentication_ref"] is None
                             for item in facts), 1)
        for item in facts:
            fact = item["payload"]["api_fact"]
            self.assertFalse(fact["response_delivery_proved"])
            self.assertEqual(fact["status_semantics"], "computed_application_result")
            self.assertNotIn("native_fact", item["payload"])
        self.assertTrue(all(row["whole_behavior_coverage"] == "unobserved" for row in rows))

    def test_late_API_acquisition_preserves_old_closed_window_and_real_times(self):
        first = self.source.fixture.request()
        enrollment = self.source.enrollment()
        observer = api.APIAsOfAdmissionV3(enrollment)
        stream = self.scheduler()
        initial = observer.ingest(self.source.batch(enrollment), admitted_at_epoch=106.)
        stream.ingest(initial[0], pipeline_observed_epoch=106.1)
        first_window = stream.advance(reference_epoch=108.)[0]
        original = first_window.as_record()
        self.source.fixture.request(cookie=first["cookie"])
        latest = observer.ingest(self.source.batch(enrollment,
            self.source.arguments(received=110.)), admitted_at_epoch=110.)
        self.assertEqual(len(latest), 1)
        stream.ingest(latest[0], pipeline_observed_epoch=110.1)
        second = stream.advance(reference_epoch=112.)[0].as_record()
        self.assertEqual(first_window.as_record(), original)
        self.assertEqual(second["server_session_id"], original["server_session_id"])
        self.assertNotEqual(second["window_id"], original["window_id"])
        admitted = second["activity"][0]["admission"]
        self.assertEqual(admitted["occurred_epoch"], 101.)
        self.assertEqual(admitted["raw_receipt_epoch"], 110.)
        self.assertEqual(admitted["proof_complete_epoch"], 110.)
        self.assertEqual(second["activity_age_at_scheduled_decision_s"][admitted["event_id"]]["point_s"], 11.)

    def test_reconstructed_API_observer_does_not_duplicate_closed_activity(self):
        self.source.fixture.request()
        enrollment = self.source.enrollment()
        batch = self.source.batch(enrollment)
        stream = self.scheduler()
        first = api.APIAsOfAdmissionV3(enrollment).ingest(batch, admitted_at_epoch=106.)
        stream.ingest(first[0], pipeline_observed_epoch=106.1)
        frozen = stream.advance(reference_epoch=108.)[0]
        replay = api.APIAsOfAdmissionV3(enrollment).ingest(batch, admitted_at_epoch=106.)
        result = stream.ingest(replay[0], pipeline_observed_epoch=108.1)
        self.assertFalse(result["accepted"])
        self.assertEqual(result["reason"], "admission_sequence_replay_or_regression")
        self.assertEqual(stream.advance(reference_epoch=110.), ())
        self.assertEqual(frozen.as_record()["activity_count"], 1)

    def test_sessionless_API_source_remains_accounted_without_q0_window(self):
        self.source.fixture.request("/healthz")
        enrollment = self.source.enrollment()
        batch = self.source.batch(enrollment)
        self.assertEqual(batch.authorized_record()["sessionless_record_count"], 1)
        self.assertEqual(api.APIAsOfAdmissionV3(enrollment).ingest(batch, admitted_at_epoch=106.), ())
        stream = self.scheduler()
        self.assertEqual(stream.advance(reference_epoch=108.), ())
        self.assertFalse(stream.diagnostics()["healthy_idle_proved"])


if __name__ == "__main__":unittest.main()
