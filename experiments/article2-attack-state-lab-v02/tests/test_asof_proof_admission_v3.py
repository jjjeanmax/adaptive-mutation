"""Actual signed/kernel-backed software fixtures; no live traffic or accuracy claim."""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import test_native_context_v2 as fixture


ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "deployment/corporate-services-v3/asof_proof_admission_v3.py"
spec = importlib.util.spec_from_file_location("asof_proof_admission_v3", SOURCE)
admission = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = admission
spec.loader.exec_module(admission)
sys.path.insert(0, str(SOURCE.parent))
import causal_windows_v3
T = fixture.T


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                      allow_nan=False).encode("ascii")


def pin(value):
    return hashlib.sha256(canonical(value)).hexdigest()


class NativeAsOfProofV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.NativeAuthorizationV2Tests.setUpClass()
        cls.fixture = fixture.NativeAuthorizationV2Tests(methodName="runTest")

    @classmethod
    def tearDownClass(cls):
        fixture.NativeAuthorizationV2Tests.tearDownClass()

    def setUp(self):
        self.registry = self.fixture.signed()
        self.profile = self.fixture.profile()
        self.profile["native_asof_admission_v3"] = {
            "schema_version": 3, "kind": admission.ENROLLMENT_KIND,
            "run_id": "independent-software-fixture-run", "reference_clock_id": "fixture-clock",
            "observer_epoch_id": "10000000-0000-4000-8000-000000000003",
            "run_origin_epoch": T, "source_boots": {"DMZ": fixture.old.BOOT, "INTERNAL": "e" * 32},
            "provider_module_sha256": hashlib.sha256(SOURCE.read_bytes()).hexdigest(),
            "max_pending_lineages": 100, "max_total_events": 1000,
            "max_total_bytes": 8 * 1024 * 1024, "lineage_ttl_s": 30.0}

    def enrollment(self):
        return admission.verify_enrollment(self.profile, expected_profile_sha256=pin(self.profile))

    def raw(self, asset, *, received=None):
        files, clock, receipt = self.fixture.fixture(asset, self.registry, received=received)
        boot = json.loads(files["capture.json"])["boot_id"]
        clock_receipt = {"schema_version": 1, "kind": "independent_measured_clock_acquisition_r08b",
            "reference_clock_id": "fixture-clock", "asset_id": asset, "boot_id": boot,
            "clock_sha256": hashlib.sha256(clock).hexdigest(),
            "reference_before_epoch": T + 1.80, "reference_received_epoch": T + 1.85,
            "qpc_duration_ns": 50_000_000}
        return files, clock, receipt, canonical(clock_receipt)

    @staticmethod
    def inventory(raw):
        files, clock, receipt, clock_receipt = raw
        values = dict(files)
        values.update({"clock.json": clock, "receipt.json": receipt,
                       "clock-receipt.json": clock_receipt})
        return pin({name: hashlib.sha256(value).hexdigest() for name, value in values.items()})

    def batch(self, asset, enrollment, *, received=None):
        raw = self.raw(asset, received=received)
        return admission.verify_native_capture_v3(*raw, enrollment,
            expected_input_inventory_sha256=self.inventory(raw))

    @staticmethod
    def repin_container(raw):
        """Re-pin container metadata only; never manufacture underlying proof."""
        files = raw[0]
        manifest = json.loads(files["capture.json"])
        for item in manifest["artifacts"]:
            item.update(sha256=hashlib.sha256(files[item["path"]]).hexdigest(), bytes=len(files[item["path"]]))
        files["capture.json"] = canonical(manifest)
        receipt = json.loads(raw[2]);receipt["raw_manifest_sha256"] = hashlib.sha256(files["capture.json"]).hexdigest()
        for name, item in receipt["files"].items():
            item.update(sha256=hashlib.sha256(files[name]).hexdigest(), bytes=len(files[name]))
        raw[2] = canonical(receipt)
        return raw

    @staticmethod
    def records(items):
        return [item.authorized_record() for item in items]

    def test_actual_verified_child_activity_precedes_late_parent_without_rewriting(self):
        enrolled = self.enrollment()
        stream = admission.NativeAsOfAdmission(enrolled)
        first = stream.ingest(self.batch("INTERNAL", enrolled, received=T + 2), admitted_at_epoch=T + 2)
        early = self.records(first)
        self.assertEqual(len(early), 4)
        self.assertTrue(all(row["record_type"] == "activity" for row in early))
        self.assertTrue(all(row["server_session_id"] == "d" * 64 for row in early))
        self.assertTrue(all(row["origin_attribution"]["status"] == "unresolved" for row in early))
        frozen = canonical(early)
        self.assertEqual(len(stream.unavailable_inventory()), 4)
        second = self.records(stream.ingest(self.batch("DMZ", enrolled, received=T + 2.2),
                                           admitted_at_epoch=T + 2.3))
        updates = [row for row in second if row["record_type"] == "lineage_update"]
        self.assertEqual(len(updates), 4)
        self.assertEqual({row["payload"]["subject_event_id"] for row in updates},
                         {row["event_id"] for row in early})
        self.assertTrue(all(row["server_session_id"] == "d" * 64 for row in updates))
        self.assertTrue(all(row["origin_attribution"]["origin_server_session_id"] == fixture.old.SESSION
                            for row in updates))
        self.assertTrue(all(row["payload"]["native_fact"] is None and
                            row["payload"]["counts_as_activity"] is False for row in updates))
        self.assertTrue(all(row["proof_complete_epoch"] == T + 2.2 and
                            row["admitted_at_epoch"] == T + 2.3 for row in updates))
        self.assertEqual(canonical(self.records(first)), frozen)
        self.assertEqual(stream.unavailable_inventory(), [])
        self.assertEqual(stream.summary()["resolved_lineages"], 4)

    def test_arrival_permutations_have_same_activity_and_final_lineage_not_same_past(self):
        enrolled = self.enrollment()
        results = []
        for order in (("DMZ", "INTERNAL"), ("INTERNAL", "DMZ")):
            stream = admission.NativeAsOfAdmission(enrolled)
            outputs = []
            for step, asset in enumerate(order):
                epoch = T + 2 + step * .2
                outputs.extend(self.records(stream.ingest(self.batch(asset, enrolled, received=epoch),
                                                         admitted_at_epoch=epoch)))
            activities = {row["event_id"]: row["payload"]["native_fact"]
                          for row in outputs if row["record_type"] == "activity"}
            lineage = {row["payload"]["subject_event_id"]: row["origin_attribution"]
                       for row in outputs if row["record_type"] == "lineage_update"}
            self.assertEqual([row["admission_sequence"] for row in outputs], list(range(1, 13)))
            self.assertTrue(all(row["admission_stream_id"] == stream.admission_stream_id for row in outputs))
            self.assertEqual(len(activities), 8)
            self.assertEqual(len(lineage), 4)
            results.append((activities, lineage))
        self.assertEqual(results[0], results[1])

    def test_no_bare_json_or_manual_constructor_can_self_assert_verification(self):
        with self.assertRaisesRegex(admission.AdmissionError, "protected_source_factory"):
            admission.AdmittedNativeEventV3({"verified": True})
        with self.assertRaisesRegex(admission.AdmissionError, "protected_source_factory"):
            admission.VerifiedNativeBatchV3({"verified": True}, None)
        stream = admission.NativeAsOfAdmission(self.enrollment())
        before = stream.summary()
        with self.assertRaisesRegex(admission.AdmissionError, "verified_native_batch"):
            stream.ingest({"proof_complete_epoch": T}, admitted_at_epoch=T + 500)
        self.assertEqual(stream.summary(), before)

    def test_accessor_copy_and_frozen_activity_cannot_be_enriched_later(self):
        enrolled = self.enrollment()
        stream = admission.NativeAsOfAdmission(enrolled)
        event = stream.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 2)[0]
        value = event.authorized_record()
        value["server_session_id"] = "invented"
        value["payload"]["native_fact"]["operation"] = "invented"
        self.assertNotEqual(event.authorized_record()["server_session_id"], "invented")
        self.assertNotEqual(event.authorized_record()["payload"]["native_fact"]["operation"], "invented")
        with self.assertRaises(AttributeError):
            event.new_field = True

    def test_raw_occurrence_first_receipt_proof_and_callback_remain_distinct(self):
        enrolled = self.enrollment()
        stream = admission.NativeAsOfAdmission(enrolled)
        rows = self.records(stream.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 3))
        self.assertTrue(all(row["occurred_epoch"] < row["raw_receipt_epoch"] <
                            row["proof_complete_epoch"] < row["admitted_at_epoch"] for row in rows))
        self.assertTrue(all(row["age_at_admission_s"] == row["admitted_at_epoch"] - row["occurred_epoch"]
                            for row in rows))
        self.assertTrue(all(row["occurred_interval_lower_epoch"] <= row["occurred_epoch"] <=
                            row["occurred_interval_upper_epoch"] <= row["proof_complete_epoch"] for row in rows))

    def test_clock_receipt_pin_epoch_domain_and_source_enrollment_are_required(self):
        enrolled = self.enrollment()
        for mutation in ("domain", "future", "boot", "inventory"):
            with self.subTest(mutation=mutation):
                raw = list(self.raw("DMZ"))
                c = json.loads(raw[3])
                if mutation == "domain":
                    c["reference_clock_id"] = "other-clock"
                elif mutation == "future":
                    c["reference_received_epoch"] = T + 1.7
                    c["reference_before_epoch"] = T + 1.65
                elif mutation == "boot":
                    c["boot_id"] = "9" * 32
                raw[3] = canonical(c)
                expected = "0" * 64 if mutation == "inventory" else self.inventory(raw)
                with self.assertRaises(admission.AdmissionError):
                    admission.verify_native_capture_v3(*raw, enrolled,
                        expected_input_inventory_sha256=expected)

    def test_tampered_authentication_flags_cannot_be_promoted_after_repinning_container(self):
        enrolled = self.enrollment()
        raw = list(self.raw("DMZ"))
        files = copy.deepcopy(raw[0])
        lines = files["journal.jsonl"].splitlines()
        row = json.loads(lines[0]);body = json.loads(row["MESSAGE"])
        body["producer_assessment"]["source_context"]["scope_match"] = False
        row["MESSAGE"] = json.dumps(body)
        lines[0] = canonical(row);files["journal.jsonl"] = b"\n".join(lines) + b"\n"
        manifest = json.loads(files["capture.json"])
        for item in manifest["artifacts"]:
            item.update(sha256=hashlib.sha256(files[item["path"]]).hexdigest(), bytes=len(files[item["path"]]))
        files["capture.json"] = canonical(manifest)
        receipt = json.loads(raw[2]);receipt["raw_manifest_sha256"] = hashlib.sha256(files["capture.json"]).hexdigest()
        for name, item in receipt["files"].items():
            item.update(sha256=hashlib.sha256(files[name]).hexdigest(), bytes=len(files[name]))
        raw[0], raw[2] = files, canonical(receipt)
        with self.assertRaisesRegex(ValueError, "producer flags"):
            admission.verify_native_capture_v3(*raw, enrolled,
                expected_input_inventory_sha256=self.inventory(raw))

    def test_identical_repeated_prefix_never_reemits_or_moves_earliest_receipt(self):
        enrolled = self.enrollment()
        stream = admission.NativeAsOfAdmission(enrolled)
        batch = self.batch("DMZ", enrolled)
        first = self.records(stream.ingest(batch, admitted_at_epoch=T + 2))
        self.assertEqual(stream.ingest(batch, admitted_at_epoch=T + 3), ())
        self.assertEqual(stream.summary()["last_admission_sequence"], len(first))
        later = self.batch("DMZ", enrolled, received=T + 3)
        self.assertEqual(stream.ingest(later, admitted_at_epoch=T + 3), ())
        self.assertTrue(all(row["proof_complete_epoch"] == T + 2 for row in first))

    def test_independently_received_clock_proof_is_a_real_late_prerequisite(self):
        enrolled = self.enrollment()
        raw = list(self.raw("DMZ"))
        clock_receipt = json.loads(raw[3])
        clock_receipt.update(reference_before_epoch=T + 2.45,
                             reference_received_epoch=T + 2.5)
        raw[3] = canonical(clock_receipt)
        batch = admission.verify_native_capture_v3(*raw, enrolled,
            expected_input_inventory_sha256=self.inventory(raw))
        stream = admission.NativeAsOfAdmission(enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "source_proof_not_received_yet"):
            stream.ingest(batch, admitted_at_epoch=T + 2.4)
        rows = self.records(stream.ingest(batch, admitted_at_epoch=T + 2.6))
        self.assertTrue(all(row["proof_complete_epoch"] == T + 2.5 for row in rows))
        self.assertTrue(all(row["raw_receipt_epoch"] == T + 1.93 for row in rows))
        self.assertTrue(all(row["occurred_epoch"] < T + 2 for row in rows))

    def test_duplicate_source_proof_is_refused_even_after_container_repinning(self):
        enrolled = self.enrollment()
        raw = list(self.raw("DMZ"))
        raw[0]["journal.jsonl"] += raw[0]["journal.jsonl"].splitlines(keepends=True)[0]
        self.repin_container(raw)
        with self.assertRaisesRegex(ValueError, "repeated Journal cursor"):
            admission.verify_native_capture_v3(*raw, enrolled,
                expected_input_inventory_sha256=self.inventory(raw))

    def test_mutated_verified_registry_is_refused_before_coordinator_state_changes(self):
        enrolled = self.enrollment()
        batch = self.batch("DMZ", enrolled)
        batch._registry.issuer_id = "changed-after-signature-validation"
        stream = admission.NativeAsOfAdmission(enrolled)
        before = stream.summary()
        with self.assertRaisesRegex(admission.AdmissionError, "verified_registry_modified"):
            stream.ingest(batch, admitted_at_epoch=T + 2)
        self.assertEqual(stream.summary(), before)

    def test_total_byte_bound_refuses_atomic_batch_and_keeps_unknown_suffix(self):
        self.profile["native_asof_admission_v3"]["max_total_bytes"] = 1
        enrolled = self.enrollment();stream = admission.NativeAsOfAdmission(enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "total_native_bytes_capacity"):
            stream.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 2)
        self.assertEqual(stream.summary()["stored_native_events"], 0)
        self.assertEqual(stream.summary()["last_admission_sequence"], 0)
        self.assertTrue(stream.summary()["halted"])

    def test_explicit_observer_epoch_and_integer_schema_are_required(self):
        for field, invalid in (("observer_epoch_id", ""), ("observer_epoch_id", "0" * 32),
                               ("schema_version", True), ("schema_version", "3"),
                               ("max_total_events", True)):
            with self.subTest(field=field, invalid=invalid):
                profile = copy.deepcopy(self.profile)
                profile["native_asof_admission_v3"][field] = invalid
                with self.assertRaises(admission.AdmissionError):
                    admission.verify_enrollment(profile, expected_profile_sha256=pin(profile))

    def test_lineage_ttl_and_pending_capacity_never_drop_child_activity(self):
        self.profile["native_asof_admission_v3"]["max_pending_lineages"] = 1
        self.profile["native_asof_admission_v3"]["lineage_ttl_s"] = 1.0
        enrolled = self.enrollment();stream = admission.NativeAsOfAdmission(enrolled)
        early = self.records(stream.ingest(self.batch("INTERNAL", enrolled, received=T + 2),
                                          admitted_at_epoch=T + 2))
        self.assertEqual(len(early), 4)
        self.assertTrue(all(row["record_type"] == "activity" for row in early))
        self.assertEqual(stream.summary()["pending_lineages"], 1)
        self.assertEqual(sum(row["reason"] == "lineage_capacity_exceeded"
                             for row in stream.unavailable_inventory()), 3)
        self.assertEqual(stream.advance(admitted_at_epoch=T + 3.1), ())
        self.assertEqual(stream.summary()["pending_lineages"], 0)
        self.assertEqual(len(stream.unavailable_inventory()), 4)
        later = self.records(stream.ingest(self.batch("DMZ", enrolled, received=T + 4),
                                          admitted_at_epoch=T + 4))
        self.assertFalse(any(row["record_type"] == "lineage_update" for row in later))
        self.assertEqual(stream.summary()["stored_native_events"], 8)

    def test_complete_strong_lineage_does_not_consume_pending_queue_capacity(self):
        self.profile["native_asof_admission_v3"]["max_pending_lineages"] = 1
        enrolled = self.enrollment();stream = admission.NativeAsOfAdmission(enrolled)
        stream.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 2)
        rows = self.records(stream.ingest(self.batch("INTERNAL", enrolled), admitted_at_epoch=T + 2.2))
        self.assertEqual(sum(row["record_type"] == "activity" for row in rows), 4)
        self.assertEqual(sum(row["record_type"] == "lineage_update" for row in rows), 4)
        self.assertEqual(stream.unavailable_inventory(), [])

    def test_total_capacity_is_explicit_fatal_suffix_not_silent_evidence_eviction(self):
        self.profile["native_asof_admission_v3"]["max_pending_lineages"] = 3
        self.profile["native_asof_admission_v3"]["max_total_events"] = 3
        enrolled = self.enrollment();stream = admission.NativeAsOfAdmission(enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "total_native_event_capacity"):
            stream.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 2)
        self.assertEqual(stream.summary()["stored_native_events"], 0)
        self.assertEqual(stream.summary()["last_admission_sequence"], 0)
        self.assertTrue(stream.summary()["halted"])
        with self.assertRaisesRegex(admission.AdmissionError, "stream_halted"):
            stream.advance(admitted_at_epoch=T + 3)

    def test_coordinator_rejects_time_regression_and_future_proof(self):
        enrolled = self.enrollment();stream = admission.NativeAsOfAdmission(enrolled)
        batch = self.batch("DMZ", enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "not_received_yet"):
            stream.ingest(batch, admitted_at_epoch=T + 1.9)
        stream.ingest(batch, admitted_at_epoch=T + 2)
        with self.assertRaisesRegex(admission.AdmissionError, "clock_regression"):
            stream.advance(admitted_at_epoch=T + 1.99)

    def test_advance_does_not_invent_a_healthy_idle_or_q0_observation(self):
        stream = admission.NativeAsOfAdmission(self.enrollment())
        self.assertEqual(stream.advance(admitted_at_epoch=T + 100), ())
        self.assertEqual(stream.summary()["stored_native_events"], 0)
        self.assertEqual(stream.summary()["last_admission_sequence"], 0)
        self.assertFalse(stream.summary()["healthy_idle_proved"])

    def test_actual_verified_source_to_scheduler_late_lineage_is_context_only(self):
        enrolled = self.enrollment()
        source = admission.NativeAsOfAdmission(enrolled)
        scheduler = causal_windows_v3.CausalAdmissionWindowsV3(
            run_id="independent-software-fixture-run", run_origin_epoch=T,
            reference_clock_id="fixture-clock", window_seconds=2.)
        child = source.ingest(self.batch("INTERNAL", enrolled, received=T + 2),
                              admitted_at_epoch=T + 2)
        for event in child:
            self.assertTrue(scheduler.ingest(event, pipeline_observed_epoch=T + 2.05)["accepted"])
        initial = scheduler.advance(reference_epoch=T + 4)
        self.assertEqual(len(initial), 1)
        frozen = initial[0].as_record()
        self.assertEqual(frozen["activity_count"], 4)
        self.assertEqual(frozen["server_session_id"], "d" * 64)
        self.assertEqual(frozen["context_update_count"], 0)
        late = source.ingest(self.batch("DMZ", enrolled, received=T + 5),
                             admitted_at_epoch=T + 5.1)
        for event in late:
            self.assertTrue(scheduler.ingest(event, pipeline_observed_epoch=T + 5.2)["accepted"])
        later = [event.as_record() for event in scheduler.advance(reference_epoch=T + 6)]
        self.assertEqual(len(later), 2)
        child_context = next(event for event in later if event["server_session_id"] == "d" * 64)
        self.assertEqual(child_context["activity_count"], 0)
        self.assertEqual(child_context["context_update_count"], 4)
        self.assertFalse(child_context["state_decision_requested"])
        self.assertEqual(sum(event["activity_count"] for event in later) + frozen["activity_count"], 8)
        self.assertEqual(initial[0].as_record(), frozen)
        self.assertEqual(child_context["public_entity_id"], frozen["public_entity_id"])
        self.assertTrue(all(event["admission"]["server_session_id"] == "d" * 64
                            for event in child_context["context_updates"]))

    def test_identical_protected_capture_replay_has_identical_admission_and_window_bytes(self):
        enrolled = self.enrollment()
        batch = self.batch("DMZ", enrolled)
        outputs = []
        for _ in range(2):
            coordinator = admission.NativeAsOfAdmission(enrolled)
            scheduler = causal_windows_v3.CausalAdmissionWindowsV3(
                run_id="independent-software-fixture-run", run_origin_epoch=T,
                reference_clock_id="fixture-clock", window_seconds=2.)
            records = coordinator.ingest(batch, admitted_at_epoch=T + 2)
            for record in records:
                self.assertTrue(scheduler.ingest(record, pipeline_observed_epoch=T + 2.1)["accepted"])
            outputs.append((canonical(self.records(records)),
                            canonical([window.as_record() for window in scheduler.advance(reference_epoch=T + 4)])))
        self.assertEqual(outputs[0], outputs[1])
        with self.assertRaisesRegex(admission.AdmissionError, "live_observer_requires"):
            admission.NativeAsOfAdmission(enrolled, mode="live")

    def test_late_old_child_discovery_cannot_replace_prior_parent_collection(self):
        enrolled = self.enrollment()
        source = admission.NativeAsOfAdmission(enrolled)
        scheduler = causal_windows_v3.CausalAdmissionWindowsV3(
            run_id="independent-software-fixture-run", run_origin_epoch=T,
            reference_clock_id="fixture-clock", window_seconds=2.)
        parent = source.ingest(self.batch("DMZ", enrolled), admitted_at_epoch=T + 2)
        for event in parent:
            scheduler.ingest(event, pipeline_observed_epoch=T + 2.1)
        first = scheduler.advance(reference_epoch=T + 4)[0]
        frozen = first.as_record()
        collection = next(item["admission"] for item in frozen["activity"]
                          if item["admission"]["payload"]["native_fact"]["operation"] == "collection_action")
        child = source.ingest(self.batch("INTERNAL", enrolled, received=T + 5),
                             admitted_at_epoch=T + 5)
        for event in child:
            scheduler.ingest(event, pipeline_observed_epoch=T + 5.1)
        late = scheduler.advance(reference_epoch=T + 6)[0].as_record()
        discovery = next(item["admission"] for item in late["activity"]
                         if item["admission"]["payload"]["native_fact"]["operation"] == "discovery_action")
        self.assertLess(discovery["occurred_epoch"], collection["occurred_epoch"])
        self.assertEqual(first.as_record(), frozen)
        self.assertNotEqual(late["server_session_id"], frozen["server_session_id"])
        self.assertGreater(late["activity_age_at_scheduled_decision_s"][discovery["event_id"]]["point_s"], 4)
        self.assertFalse(discovery["physical_client_agent_proved"])


if __name__ == "__main__":
    unittest.main()
