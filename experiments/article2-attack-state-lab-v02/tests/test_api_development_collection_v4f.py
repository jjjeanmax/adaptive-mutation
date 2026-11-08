"""Genuine signed software fixtures; no VM, HTTP, fit or timing-performance claim."""
from concurrent.futures import Future
from dataclasses import asdict, replace
import hashlib
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(LAB/"deployment/eve-ng-operator"), str(Path(__file__).parent)]
import api_clock_channel_v4 as old_clock
import api_clock_channel_v4f as clock
import api_development_collection_v4f as current
import test_api_development_collection_v4 as fixtures


class ImmediateExecutor:
    def __init__(self, **kwargs): pass
    def submit(self, fn):
        future = Future()
        try: future.set_result(fn())
        except BaseException as error: future.set_exception(error)
        return future
    def shutdown(self, **kwargs): pass


class DeferredClockTests(unittest.TestCase):
    def setUp(self):
        import tempfile
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.timer = fixtures.Time()
        self.connection = fixtures.ClockConnection(self.timer, "fixture-boot")
        self.directory = Path(self.temp.name)/"clock"
        self.channel = clock.DeferringActualClockChannelV4f(self.connection, "INTERNAL", "fixture-boot",
            self.directory, "fixture-reference", wall_ns=self.timer.wall, perf_ns=self.timer.wall)
        self.addCleanup(self.channel.close)
        self.original_write = self.connection.write

    def slow(self, *, seconds=.3, mutate=None):
        def write(text):
            self.original_write(text)
            if "query_id" in json.loads(text):
                if mutate:
                    value = json.loads(self.connection.output[-1]); mutate(value)
                    self.connection.output[-1] = old_clock.canonical(value)+b"\n"
                self.timer.sleep(seconds)
        self.connection.write = write

    def test_only_post_poll_RTT_can_defer_and_originals_survive(self):
        self.channel.sample(); self.channel.sample(); self.channel.capsule()
        self.slow()
        self.assertIsNone(self.channel.sample_after_poll())
        self.assertEqual(len(self.channel.samples), 2)
        self.assertEqual(len(self.channel.capsules), 1)
        raw = (self.directory/"reply-003.raw").read_bytes()
        receipt = json.loads((self.directory/"reply-003-receipt.json").read_bytes())
        self.assertEqual(receipt["raw_sha256"], old_clock.sha(raw))
        self.assertGreater(receipt["reference_after_epoch"]-receipt["reference_before_epoch"], .25)
        self.connection.write = self.original_write
        self.channel.sample_after_poll(); self.channel.capsule()
        self.assertEqual(self.channel.sequence, 4)
        self.assertEqual(len(self.channel.samples), 3)
        self.assertNotIn(json.loads(raw)["native_epoch"], [p["native_epoch"] for p in self.channel.samples])

    def test_slow_initial_anchor_is_fatal_without_retry(self):
        self.slow()
        with self.assertRaisesRegex(ValueError, "uncertain_or_reference_step"):
            self.channel.sample()
        self.assertEqual(self.channel.sequence, 1)
        self.assertFalse((self.directory/"deferred-001.json").exists())

    def test_slow_wrong_boot_and_nonfinite_packet_are_fatal(self):
        for change in (lambda p:p.update(boot_id="wrong"), lambda p:p.update(native_epoch=float("nan"))):
            self.slow(mutate=change)
            with self.assertRaises(ValueError): self.channel.sample_after_poll()
        self.assertEqual(self.channel.observed_packets, [])

    def test_reference_QPC_mismatch_and_negative_elapsed_are_not_deferrable(self):
        self.channel.perf_ns = lambda: 0
        self.slow()
        with self.assertRaisesRegex(ValueError, "uncertain_or_reference_step"):
            self.channel.sample_after_poll()
        self.assertFalse((self.directory/"deferred-001.json").exists())

    def test_regression_through_rejected_packet_cannot_be_hidden(self):
        self.channel.sample(); self.channel.sample()
        self.slow()
        self.channel.sample_after_poll()
        floor = self.channel.observed_packets[-1]["native_monotonic_ns"]
        def regressed(text):
            self.original_write(text)
            if "query_id" in json.loads(text):
                value = json.loads(self.connection.output[-1]); value["native_monotonic_ns"] = floor-1
                self.connection.output[-1] = old_clock.canonical(value)+b"\n"
        self.connection.write = regressed
        with self.assertRaisesRegex(ValueError, "including_deferred"):
            self.channel.sample_after_poll()


class DeferredCollectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixtures.APIDevelopmentCollectionV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixtures.APIDevelopmentCollectionV4Tests.tearDownClass()

    def setUp(self):
        self.f = fixtures.APIDevelopmentCollectionV4Tests("runTest"); self.f.setUp()
        self.addCleanup(self.f.doCleanups)
        self.policy = current.canonical(asdict(current.CollectionPolicyV4f()))+b"\n"

    def run_capture(self, *, slow_queries=(), seconds=.3, wrong_boot_query=None, source_delay=None,
                    quiet_until_release=False):
        f = self.f
        class Wire(fixtures.ClockConnection, fixtures.Connection):
            def write(obj, text):
                super().write(text)
                query_id = json.loads(text).get("query_id")
                if query_id is not None and query_id == wrong_boot_query:
                    value = json.loads(obj.output[-1]); value["boot_id"] = "wrong-boot"
                    obj.output[-1] = current.canonical(value)+b"\n"
                if query_id in slow_queries: f.timer.sleep(seconds)
        self.wire = Wire(f.timer, f.source["boot_id"])
        class ExactClock(clock.DeferringActualClockChannelV4f):
            def __init__(obj, *args, **kwargs):
                super().__init__(*args, **dict(kwargs, perf_ns=f.timer.wall))
        f.delay_capture_at = source_delay
        def ready(value): f.ready.append(value); return {"control_released":True}
        def capture(*args):
            if quiet_until_release and not f.ready:
                with patch.object(f.fixture.fixture, "request"):
                    return f.capture(*args)
            return f.capture(*args)
        with patch.object(current, "ActualClockChannel", ExactClock), \
             patch.object(current, "ThreadPoolExecutor", ImmediateExecutor), \
             patch.object(fixtures.api, "collect_root_prefix_v3", side_effect=capture):
            self.outcome = current.collect_api_development_v4f(f.source_path,
                expected_source_sha256=f.source_sha,
                connections=[("SOC", fixtures.Connection()), ("INTERNAL", self.wire)], config=f.config,
                policy_raw=self.policy, expected_policy_sha256=current.sha(self.policy),
                output_directory=f.root/"collection-f", on_ready_callback=ready,
                wall_ns=f.timer.wall, perf_counter=f.timer.perf, sleep=f.timer.sleep)
        self.pins = {"expected_artifact_inventory_sha256":self.outcome.artifact_inventory_sha256,
            "expected_admission_inventory_sha256":self.outcome.admission_inventory_sha256,
            "expected_profile_sha256":self.outcome.profile_sha256,
            "expected_policy_sha256":current.sha(self.policy)}
        return self.outcome

    def test_later_good_clock_keeps_first_RAW_and_delays_proof_without_extra_queries(self):
        outcome = self.run_capture(slow_queries={4})  # event first RAW at poll1, its clock is rejected
        self.assertTrue(outcome.status.startswith("complete_API_V4f"))
        mapping = json.loads((outcome.directory/"clock-query-capsule-map.json").read_bytes())
        self.assertEqual(mapping["deferred_query_ids"], [4])
        self.assertEqual(len(mapping["capsules"]), 40)
        self.assertEqual(len(self.f.calls), 40)
        self.assertEqual([p["query_id"] for p in self.wire.sent if "query_id" in p], list(range(1,43)))
        self.assertEqual(self.wire.sent[-1], {"stop":True})
        self.assertTrue(all(abs(t-(self.f.calls[0]+2*i)) < 1e-7 for i,t in enumerate(self.f.calls)))
        first = json.loads((outcome.directory/"poll-001/receipt.json").read_bytes())
        later = json.loads((outcome.directory/"clock-INTERNAL/clock-receipt-002.json").read_bytes())
        before_later = later["reference_received_epoch"]-.0001
        with self.assertRaisesRegex(ValueError, "lacks_acquired_covering"):
            current.verify_api_development_prefix_v4f(outcome.directory, prefix_count=2,
                as_of_epoch=before_later, **self.pins)
        batch = current.verify_api_development_prefix_v4f(outcome.directory, prefix_count=2,
            as_of_epoch=later["reference_received_epoch"], **self.pins)
        self.assertIs(type(batch), fixtures.api.VerifiedAPIBatchV3)
        event = batch.authorized_record()["events"][0]
        self.assertEqual(event["raw_receipt_epoch"], first["reference_received_epoch"])
        self.assertEqual(event["proof_complete_epoch"], later["reference_received_epoch"])
        full = current.verify_api_development_collection_v4f(outcome.directory, **self.pins)
        self.assertEqual(full.authorized_record()["all_record_count"], 1)
        self.assertEqual(full.authorized_record()["events"][0]["proof_complete_epoch"],
                         event["proof_complete_epoch"])

    def test_deferred_bootstrap_releases_only_after_next_genuine_empty_good_read(self):
        outcome = self.run_capture(slow_queries={3}, quiet_until_release=True)
        self.assertTrue(outcome.status.startswith("complete_API_V4f"))
        self.assertEqual(len(self.f.ready), 1)
        ready = self.f.ready[0]
        self.assertGreater(ready["ready_reference_epoch"], self.f.calls[1])
        self.assertEqual(len(self.f.calls), 40)
        self.assertIs(type(current.verify_api_development_collection_v4f(outcome.directory, **self.pins)),
                      fixtures.api.VerifiedAPIBatchV3)

    def test_deferred_baseline_does_not_hide_unexpected_activity_before_READY(self):
        outcome = self.run_capture(slow_queries={3})
        self.assertEqual(outcome.status, "HOLD")
        self.assertEqual(self.f.ready, [])
        self.assertEqual(json.loads((outcome.directory/"result.json").read_bytes())["failure"]["reason"],
                         "baseline_not_empty_no_client_release")

    def test_sealed_rejected_reply_cannot_be_replaced_after_collection(self):
        outcome = self.run_capture(slow_queries={4})
        path = outcome.directory/"clock-INTERNAL/reply-004.raw"
        path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError, "sealed_V4f_artifacts_changed"):
            current.verify_api_development_collection_v4f(outcome.directory, **self.pins)

    def test_terminal_uncovered_tail_is_HOLD_but_covered_prefix_stays_genuine(self):
        outcome = self.run_capture(slow_queries={42})
        self.assertEqual(outcome.status, "HOLD")
        result = json.loads((outcome.directory/"result.json").read_bytes())
        self.assertEqual(result["failure"]["reason"], "API_V4f_uncovered_final_tail_clock_pending")
        self.assertEqual(len(self.f.calls), 40)
        with self.assertRaisesRegex(ValueError, "tail_never_fully_admitted"):
            current.verify_api_development_collection_v4f(outcome.directory, **self.pins)
        self.assertIs(type(current.verify_api_development_prefix_v4f(outcome.directory,
            prefix_count=39, **self.pins)), fixtures.api.VerifiedAPIBatchV3)
        with self.assertRaisesRegex(ValueError, "lacks_acquired_covering"):
            current.verify_api_development_prefix_v4f(outcome.directory, prefix_count=40, **self.pins)

    def test_wrong_boot_stops_and_retains_failed_reply_no_READY_repeat(self):
        outcome = self.run_capture(wrong_boot_query=4)
        self.assertEqual(outcome.status, "HOLD")
        self.assertEqual(len(self.f.calls), 2)
        self.assertEqual(len(self.f.ready), 1)
        self.assertTrue((outcome.directory/"clock-INTERNAL/reply-004.raw").is_file())
        with self.assertRaisesRegex(ValueError, "failed_collection"):
            current.verify_api_development_collection_v4f(outcome.directory, **self.pins)

    def test_slow_packet_does_not_relax_fixed_cadence_or_retry(self):
        outcome = self.run_capture(slow_queries={4}, seconds=2.3)
        self.assertEqual(outcome.status, "HOLD")
        result = json.loads((outcome.directory/"result.json").read_bytes())
        self.assertEqual(result["failure"]["reason"], "fixed_API_collection_cadence_overrun_no_catchup")
        self.assertEqual(len(self.f.calls), 2)
        self.assertEqual([p["query_id"] for p in self.wire.sent if "query_id" in p], [1,2,3,4])

    def test_bad_initial_anchor_never_releases_and_policy_guards_are_closed(self):
        outcome = self.run_capture(slow_queries={1})
        self.assertEqual(outcome.status, "HOLD"); self.assertEqual(self.f.calls, []); self.assertEqual(self.f.ready, [])
        for change in ({"maximum_clock_RTT_seconds":.3}, {"poll_period_seconds":3.},
                       {"maximum_wall_QPC_difference_seconds":.1}, {"maximum_clock_capsules":42}):
            with self.assertRaisesRegex(ValueError, "new_policy_version"):
                replace(current.CollectionPolicyV4f(), **change).validate()

    def test_original_sources_and_provider_are_unchanged(self):
        pins = {"api_development_collection_v4e.py":"e3e42dfeb41294935bae7ccbc334f95b44de8f679279f4b2246ba3a5f3de8017",
                "api_clock_channel_v4.py":clock.ORIGINAL_CLOCK_SHA256}
        for name, digest in pins.items():
            self.assertEqual(hashlib.sha256((LAB/"deployment/eve-ng-operator"/name).read_bytes()).hexdigest(), digest)
        self.assertEqual(fixtures.api._MODULE_SHA, current.API_PROVIDER_SHA256)


if __name__ == "__main__": unittest.main()
