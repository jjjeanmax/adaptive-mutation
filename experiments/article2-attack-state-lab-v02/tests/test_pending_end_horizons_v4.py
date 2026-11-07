"""Signed SOFTWARE sources plus explicitly constructed control-clock metadata.

These tests do not measure a real session close, client or phase truth.
"""
import copy
from pathlib import Path
import sys
import unittest

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(Path(__file__).parent), str(LAB/"deployment/corporate-cohort-v4"),
               str(LAB/"deployment/eve-ng-operator")]
import pending_end_horizons_v4 as ends
import native_development_client_v4 as clock
import test_development_joint_supervisor_v4e as fixtures


class PendingEndHorizonTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixtures.GenuineClockBindingTests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixtures.GenuineClockBindingTests.doClassCleanups()
    def setUp(self):
        self.f = fixtures.GenuineClockBindingTests("runTest"); self.f.setUp()
        self.addCleanup(self.f.doCleanups)
    def api(self):
        batch = self.f.api.batch(self.f.api.enrollment())
        raw = self.f.api.files()["requests-v3.jsonl"]
        return batch, raw
    def native_args(self):
        source = self.f.native_batch.authorized_record()
        parent = next(e["entity"] for e in source["events"] if e["entity"]["asset_id"] == "DMZ")
        t = self.f.native_fixture.T
        samples = [{"accepted":True, "reference_before_epoch":t+d+2.,
            "reference_after_epoch":t+d+2.1, "qpc_duration_ns":100000000,
            "native":{"native_epoch":t+d, "native_monotonic_ns":int((20+d)*1e9), "boot_id":"USERS-SOFTWARE-boot"},
            "qemu_binding":{"pid":123,"start_ticks":456}} for d in (-2.,-1.,3.,4.)]
        support = clock.client_clock_support_v4(samples, "fixture-clock")
        def record(op, delta): return {"operation":op, "result":"success",
            "operator_return_wall_ns":int((t+delta)*1e9), "operator_return_monotonic_ns":int((20+delta)*1e9)}
        opened = record("open_session",0.); opened["response_session_claim"] = parent["server_session_id"]
        control = {"kind":"SOFTWARE_original_controller_metadata", "control":{"records":[opened,
            record("remote_inventory",1.), record("remote_read_fixture",2.)]},
            "finished_reference_epoch":t+500., "owned_exit_verified":True}
        def pair(value):
            raw = ends.canonical(value); return raw, ends.sha(raw)
        a,b = pair(control),pair(support)
        return {"controller_raw":a[0],"controller_sha256":a[1],
                "clock_support_raw":b[0],"clock_support_sha256":b[1]},control,support
    def native(self, args):
        return ends.pending_native_horizons(self.f.native_batch,self.f.enrollment,**args)
    def test_original_before_after_rotation_retires_old_SID_not_claim_field(self):
        first = self.f.api.fixture.request(); self.f.api.fixture.login(cookie=first["cookie"])
        batch, raw = self.api(); events = batch.authorized_record()["events"]
        login = next(e for e in events if e["fact"].get("authentication") is not None)
        self.assertNotIn("oldSID",login["actual_claim"])
        pairs = ends.pending_API_ends(batch,raw,original_journal_sha256=ends.sha(raw))
        values = [ends.annotation.plan.strict(p[0]) for p in pairs]
        retired = next(v for v in values if v["reason"] == "old_SID_retirement")
        before = next(ends.annotation.plan.strict(line)["api_record_v2"]["session_before"]["session_id"]
            for line in raw.splitlines() if ends.annotation.plan.strict(line)["api_record_v2"]["authentication"] is not None)
        self.assertEqual(retired["entity"]["actual_server_session_id"],before)
        self.assertEqual(retired["occurrence_bracket"],[login["occurred_interval_lower_epoch"],login["occurred_interval_upper_epoch"]])
        self.assertEqual(retired["basis_receipt_sha256"],login["raw_receipt_sha256"])
        self.assertTrue(any(v["reason"] == "declared_observation_horizon" and
            v["entity"]["actual_server_session_id"] == login["actual_claim"]["server_session_id"] for v in values))
    def test_source_prefix_tamper_cannot_be_rescued_by_new_external_hash(self):
        batch,raw = self.api(); changed = raw.replace(b'"sequence":1',b'"sequence":9',1)
        self.assertNotEqual(changed,raw)
        with self.assertRaisesRegex(ValueError,"typed_prefix_byte_mismatch"):
            ends.pending_API_ends(batch,changed,original_journal_sha256=ends.sha(changed))
        with self.assertRaisesRegex(ValueError,"genuine_full_API"):
            ends.pending_API_ends(batch.authorized_record(),raw,original_journal_sha256=ends.sha(raw))
    def test_API_horizon_is_last_original_outcome_for_exact_SID_only(self):
        first = self.f.api.fixture.request(); self.f.api.fixture.request(cookie=first["cookie"])
        batch,raw = self.api(); values = ends.pending_API_ends(batch,raw,original_journal_sha256=ends.sha(raw))
        chosen = ends.annotation.plan.strict(values[0][0])["entity"]
        selected = ends.pending_API_ends(batch,raw,original_journal_sha256=ends.sha(raw),exact_entities=[chosen])
        value = ends.annotation.plan.strict(selected[0][0])
        event = max((e for e in batch.authorized_record()["events"] if e["actual_claim"]["server_session_id"] ==
            chosen["actual_server_session_id"]),key=lambda e:e["source_sequence"])
        self.assertEqual(value["reason"],"declared_observation_horizon")
        self.assertEqual(value["occurrence_bracket"],[event["occurred_interval_lower_epoch"],event["occurred_interval_upper_epoch"]])
    def test_native_horizon_maps_actual_last_success_return_not_capture_or_footer(self):
        args,control,support = self.native_args(); pairs = self.native(args)
        self.assertEqual(len(pairs),2)
        for raw,pin in pairs:
            value = ends.annotation.plan.strict(raw); self.assertEqual(ends.sha(raw),pin)
            wall = control["control"]["records"][-1]["operator_return_wall_ns"]/1e9
            self.assertEqual(value["occurrence_bracket"],[wall+support["offset_seconds"]-support["uncertainty_seconds"],
                wall+support["offset_seconds"]+support["uncertainty_seconds"]])
            self.assertEqual(value["basis_receipt_sha256"],args["controller_sha256"])
            self.assertEqual(value["clock_receipt_sha256"],args["clock_support_sha256"])
            self.assertLess(value["occurrence_bracket"][1],control["finished_reference_epoch"])
            self.assertEqual(set(value),{"kind","entity","reason","occurrence_bracket","basis_receipt_sha256","clock_receipt_sha256"})
    def test_native_recomputed_clock_summary_and_parent_binding_are_required(self):
        args,control,support = self.native_args()
        support["offset_seconds"] += 50; args["clock_support_raw"] = ends.canonical(support)
        args["clock_support_sha256"] = ends.sha(args["clock_support_raw"])
        with self.assertRaisesRegex(ValueError,"clock_support_changed"): self.native(args)
        args,control,_ = self.native_args(); control["control"]["records"][0]["response_session_claim"] = "f"*64
        args["controller_raw"] = ends.canonical(control); args["controller_sha256"] = ends.sha(args["controller_raw"])
        with self.assertRaisesRegex(ValueError,"parent_response_not_bound"): self.native(args)
    def test_native_other_genuine_enrollment_cannot_rebind_source_clock(self):
        args,_,_ = self.native_args(); profile = copy.deepcopy(self.f.enrollment.authorized_record()["profile"])
        profile["native_delegated_admission_v3"]["reference_clock_id"] = "other-clock"
        provider = ends.annotation.oracle.providers()[1]
        other = provider.verify_enrollment(profile,expected_profile_sha256=ends.sha(provider.c.canonical(profile)))
        with self.assertRaisesRegex(ValueError,"profile_pin_mismatch"):
            ends.pending_native_horizons(self.f.native_batch,other,**args)


if __name__ == "__main__": unittest.main()
