"""Coverage boundary fixtures only; no measured corporate accuracy or live IO."""
import copy
import hashlib
import json
from pathlib import Path
import tempfile
import unittest

import coverage_evidence_r08 as coverage
import enterprise_inputs_r08 as inputs
import test_native_context_v2 as fixture


class CoverageEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.NativeAuthorizationV2Tests.setUpClass()

    @classmethod
    def tearDownClass(cls):
        fixture.NativeAuthorizationV2Tests.tearDownClass()

    def source(self):
        source = fixture.NativeAuthorizationV2Tests(methodName="runTest")
        profile = source.profile()
        profile[inputs.ENROLLMENT_FIELD] = {
            "schema_version": 1,
            "service_classes": {"DMZ": "application_host", "INTERNAL": "internal_service"},
            "interaction_classes": {"open_session": "native_session", "inventory": "native_inventory",
                                    "remote_inventory": "native_remote", "read_fixture": "native_collection"},
            "principal_roles": [{"principal_id": "qa_tr", "role": "quality_assurance",
                                 "valid_from_epoch": fixture.T-10, "valid_until_epoch": fixture.T+10}],
        }
        source.profile = lambda: copy.deepcopy(profile)
        return source

    @staticmethod
    def change_capture(bundle, transform):
        files, clock, receipt = bundle
        files = dict(files)
        manifest = json.loads(files["capture.json"])
        transform(manifest)
        files["capture.json"] = fixture.encoded(manifest)
        value = json.loads(receipt)
        value["raw_manifest_sha256"] = fixture.c.sha(files["capture.json"])
        value["files"]["capture.json"].update(
            sha256=fixture.c.sha(files["capture.json"]), bytes=len(files["capture.json"]))
        return files, clock, fixture.encoded(value)

    def prepared(self, root, *, empty_internal=False, change=None, approved=True):
        source = self.source()
        signed = source.signed(approved=approved)
        bundle = source.fixture("DMZ", signed)
        if change is not None:
            bundle = self.change_capture(bundle, change)
        sources = {"DMZ": bundle}
        if empty_internal:
            sources["INTERNAL"] = source.select_fixture("INTERNAL", signed, set())
        index = source.write_index(root, sources)
        output = root / "prepared"
        result = fixture.prepare.prepare(index, fixture.c.sha(index.read_bytes()), output)
        rows, profile, native, _, authorization = fixture.prepare.load_prepared(
            output, result["manifest_sha256"])
        batch = inputs.admit_inputs(rows, profile, authorization, native)
        return batch, output, result["manifest_sha256"]

    def test_positive_events_do_not_attest_full_interval_or_idle(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            self.assertEqual(admitted.statuses_for(batch), ["unobserved"]*len(batch.records))
            self.assertFalse(admitted.evidence["positive_interval_health_supported"])
            for diagnostic in admitted.diagnostics_for(batch):
                self.assertGreater(diagnostic["observed_event_count"], 0)
                self.assertFalse(diagnostic["interval_complete"])
                self.assertIn("journal_retention_loss_and_consumer_watermark_unattested",
                              diagnostic["reason_codes"])
                self.assertIn("requested_receipt_interval_extends_beyond_capture_snapshot",
                              diagnostic["reason_codes"])
                self.assertFalse(diagnostic["positive_event_presence_is_interval_completeness"])

    def test_even_future_decision_does_not_extend_snapshot_to_receipt_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            times = [20.+i for i in range(len(batch.records))]
            diagnostics = admitted.diagnostics_for(batch, times)
            self.assertTrue(all(value["coverage"] == "unobserved" for value in diagnostics))
            self.assertTrue(all(not value["requested_interval_inside_each_snapshot"] for value in diagnostics))
            self.assertEqual(diagnostics[-1]["requested_receipt_interval_epoch"][1], fixture.T+times[-1])
            snapshot = admitted.evidence["sources"][0]
            self.assertAlmostEqual(snapshot["raw_native_interval_epoch"][1] -
                                   snapshot["raw_native_interval_epoch"][0], .3, places=5)
            self.assertAlmostEqual(snapshot["actual_first_complete_receipt_epoch"], fixture.T+2.)

    def test_empty_background_asset_retains_hashed_scope_but_never_healthy_idle(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory), empty_internal=True)
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            internal = next(item for item in admitted.evidence["sources"] if item["asset_id"] == "INTERNAL")
            self.assertEqual(internal["journal_bytes"], 0)
            self.assertEqual(internal["journal_sha256"], hashlib.sha256(b"").hexdigest())
            self.assertFalse(internal["continuity_attested"])
            self.assertEqual(set(internal["enrolled_sensors"]),
                             {"internal-native-endpoint", "internal-native-auth"})
            self.assertNotIn("healthy_idle", admitted.statuses_for(batch))

    def test_direct_constructor_raw_status_and_foreign_batch_are_refused(self):
        with self.assertRaisesRegex(ValueError, "pinned native"):
            coverage.AdmittedCoverage({"healthy": True}, {})
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            left, right = root/"left", root/"right"
            left.mkdir(); right.mkdir()
            batch, prepared, pin = self.prepared(left)
            other, _, _ = self.prepared(right, approved=False)
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=prepared, manifest_sha256=pin)
            # Same event shape with a different pinned authorization registry
            # cannot borrow the first source's coverage evidence.
            with self.assertRaisesRegex(ValueError, "exact protected events and profile"):
                admitted.statuses_for(other)
            with self.assertRaisesRegex(ValueError, "AdmittedEnterpriseBatch"):
                admitted.statuses_for(["observed"])
            with self.assertRaises(AttributeError):
                admitted._evidence = b"{}"

    def test_decisions_cannot_predate_first_receipt_or_use_boolean_nan(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            for value in (0., True, float("nan"), float("inf"), "2"):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    admitted.statuses_for(batch, [value]*len(batch.records))
            with self.assertRaisesRegex(ValueError, "one coverage decision"):
                admitted.diagnostics_for(batch, [])

    def test_detached_evidence_cannot_inject_health_or_change_bindings(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            initial = admitted.snapshot_sha256
            value = admitted.evidence
            value["positive_interval_health_supported"] = True
            value["sources"][0]["continuity_attested"] = True
            value["event_capture_manifest_sha256"].clear()
            self.assertFalse(admitted.evidence["positive_interval_health_supported"])
            self.assertEqual(initial, admitted.snapshot_sha256)
            self.assertEqual(admitted.statuses_for(batch), ["unobserved"]*len(batch.records))

    def test_monotonic_discontinuity_refused_even_if_existing_event_replay_accepts(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory), change=lambda value:
                value.update(native_end_monotonic_ns=9_000_000_001))
            with self.assertRaisesRegex(ValueError, "wall/monotonic clock discontinuity"):
                coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)

    def test_daemon_pid_reset_refused_without_promoting_two_good_audit_counters(self):
        def change(value):
            value["audit_initial_status"]["pid"] = "200"
            value["audit_final_status"]["pid"] = "201"
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory), change=change)
            with self.assertRaisesRegex(ValueError, "audit daemon reset"):
                coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)

    def test_unchanged_daemon_pid_is_only_snapshot_evidence(self):
        def change(value):
            value["audit_initial_status"]["pid"] = "200"
            value["audit_final_status"]["pid"] = "200"
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory), change=change)
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            self.assertFalse(admitted.evidence["sources"][0]["audit_daemon_pid_evidence_missing"])
            self.assertEqual(admitted.statuses_for(batch), ["unobserved"]*len(batch.records))

    def test_pinned_monitor_enrollment_tamper_refused_before_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            manifest = json.loads((root/"manifest.json").read_bytes())
            path = root/manifest["sources"][0]["raw_files"]["native-enrollment.json"]
            path.write_bytes(path.read_bytes()+b" ")
            with self.assertRaisesRegex(ValueError, "checksum|digest"):
                coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)

    def test_clock_uncertainty_uses_conservative_inner_snapshot_interval(self):
        with tempfile.TemporaryDirectory() as directory:
            batch, root, pin = self.prepared(Path(directory))
            admitted = coverage.admit_native_v2_coverage(batch, prepared_root=root, manifest_sha256=pin)
            value = admitted.evidence["sources"][0]
            start, end = value["raw_native_interval_epoch"]
            lower, upper = value["measured_clock_offset_bounds_s"]
            self.assertGreater(upper, lower)
            self.assertEqual(value["conservative_snapshot_interval_epoch"], [start+upper, end+lower])
            self.assertLess(end+lower-(start+upper), end-start)


if __name__ == "__main__":
    unittest.main()
