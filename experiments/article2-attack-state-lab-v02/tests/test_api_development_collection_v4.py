"""Synthetic signed source/transport fixtures; no VM, HTTP or accuracy claim."""
import ast
import base64
import copy
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
OPERATOR = LAB/"deployment/eve-ng-operator"
sys.path.insert(0, str(OPERATOR))
import api_clock_channel_v4 as clock
import api_development_collection_v4 as collection

spec = importlib.util.spec_from_file_location("collector_v4_signed_fixtures", LAB/"tests/test_api_capture_admission_v3.py")
signed = importlib.util.module_from_spec(spec)
spec.loader.exec_module(signed)
api = collection.api_provider()


class Time:
    def __init__(self): self.ns = 100_000_000_000
    def wall(self): return self.ns
    def perf(self): return self.ns/1e9
    def sleep(self, seconds): self.ns += max(1, round(seconds*1e9))


class ClockConnection:
    def __init__(self, timer, boot):
        self.timer, self.boot = timer, boot
        self.output, self.sent, self.closed = [], [], False
        self.bad_reply = None
        self.stdin = self
        self.channel = self
        self.stderr = io.BytesIO()
    def exec_command(self, command, **kwargs):
        self.command = command
        self.output.append(b'{"status":"clock_loop_ready"}\n')
        return self, self, self.stderr
    def makefile(self, mode): return self
    def write(self, text):
        value = json.loads(text)
        self.sent.append(value)
        if "query_id" in value:
            self.timer.sleep(.001)
            raw = clock.canonical({"query_id":value["query_id"], "native_epoch":self.timer.ns/1e9,
                "native_monotonic_ns":self.timer.ns, "boot_id":self.boot})+b"\n"
            self.output.append(self.bad_reply if self.bad_reply is not None else raw)
    def flush(self): pass
    def shutdown_write(self): pass
    def readline(self, limit): return self.output.pop(0)[:limit]
    def read(self, limit): return b""
    def recv_exit_status(self): return 0
    def close(self): self.closed = True


class APIClockChannelV4Tests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)/"clock"
        self.timer = Time(); self.connection = ClockConnection(self.timer, "fixture-boot")
        self.channel = clock.ActualClockChannel(self.connection, "INTERNAL", "fixture-boot", self.folder,
            "fixture-reference", wall_ns=self.timer.wall, perf_ns=self.timer.wall)
        self.addCleanup(self.channel.close)

    def test_clock_loop_wire_is_identical_and_capsules_exceed_native_without_modifying_it(self):
        tree = ast.parse((LAB/"deployment/native-state-sensor/native_pilot_operator.py").read_bytes())
        source = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
            and any(isinstance(t, ast.Name) and t.id == "CLOCK_LOOP" for t in n.targets))
        self.assertEqual(clock.CLOCK_LOOP, source)
        self.channel.sample(); self.channel.sample(); self.channel.capsule()
        for _ in range(40):
            self.channel.sample(); self.channel.capsule()
        self.assertEqual(len(self.channel.capsules), 41)
        last = json.loads(self.channel.capsules[-1][0])
        self.assertEqual(last["samples"], self.channel.samples[:2]+[self.channel.samples[-1]])
        self.assertEqual(len(last["samples"]), 3)
        receipt = json.loads(self.channel.capsules[-1][1])
        self.assertEqual(receipt["kind"], "independent_api_v3_clock_acquisition")
        self.assertEqual(receipt["sha256"], clock.sha(self.channel.capsules[-1][0]))
        self.assertTrue((self.folder/"reply-042-receipt.json").is_file())

    def test_malformed_original_reply_and_first_receipt_survive_refusal(self):
        self.connection.bad_reply = b"not-json\xff\n"
        with self.assertRaises((ValueError, UnicodeError)):
            self.channel.sample()
        self.assertEqual((self.folder/"reply-001.raw").read_bytes(), b"not-json\xff\n")
        receipt = json.loads((self.folder/"reply-001-receipt.json").read_bytes())
        self.assertEqual(receipt["raw_sha256"], clock.sha(b"not-json\xff\n"))
        self.assertEqual(len(self.channel.samples), 0)

    def test_query_capacity_reserves_stop_packet_and_no_capsule_without_new_sample(self):
        self.channel.sample(); self.channel.sample(); self.channel.capsule()
        with self.assertRaisesRegex(ValueError, "new_support"):
            self.channel.capsule()
        while self.channel.sequence < 63:
            self.channel.sample()
        with self.assertRaisesRegex(ValueError, "query_capacity"):
            self.channel.sample()
        self.channel.close()
        self.assertEqual(len(self.connection.sent), 64)
        self.assertEqual(self.connection.sent[-1], {"stop":True})

    def test_reference_discontinuity_is_not_repaired(self):
        self.channel.sample()
        original = self.connection.write
        def jump(text):
            original(text)
            self.timer.ns -= 2_000_000_000
        self.connection.write = jump
        with self.assertRaisesRegex(ValueError, "reference_step"):
            self.channel.sample()
        self.assertTrue((self.folder/"reply-002.raw").is_file())


class Transport:
    def is_active(self): return True
    def is_authenticated(self): return True
    def get_remote_server_key(self): return self
    def asbytes(self): return b"synthetic-root-SSH-key"


class Connection:
    def get_transport(self): return Transport()


class APIDevelopmentCollectionV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): signed.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls): signed.APICaptureAdmissionV3Tests.tearDownClass()

    def setUp(self):
        self.fixture = signed.APICaptureAdmissionV3Tests("runTest")
        self.fixture.setUp(); self.addCleanup(self.fixture.doCleanups)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.timer = Time()
        self.source = self.source_record()
        self.source_path = self.root/"actual-source.json"
        self.source_path.write_bytes(clock.canonical({"exit_code":0, "status":"fixture_actual_activation",
            "result":{"status":"new_API_V3_active_same_port_actual_producer_baseline_required",
                      "actual_source":self.source}})+b"\n")
        self.source_sha = clock.sha(self.source_path.read_bytes())
        pin = "SHA256:"+base64.b64encode(__import__("hashlib").sha256(Transport().asbytes()).digest()).decode().rstrip("=")
        self.config = collection.CollectionConfigV4("capacity-fixture-run", "own-1", "fixture-reference",
            {"SOC":pin, "INTERNAL":pin})
        self.policy = clock.canonical(collection.asdict(collection.CollectionPolicyV4()))+b"\n"
        self.calls, self.ready = [], []
        self.capture_failure_at = None
        self.dirty_baseline = False
        self.delay_capture_at = None

    def source_record(self):
        metadata = self.fixture.metadata; old = metadata["legacy_metadata_v2"]
        return {"asset_id":"INTERNAL", "boot_id":old["boot_id"], "case_id":old["case_id"],
            "producer_id":old["producer_id"], "pid":old["pid"], "start_ticks":1000, "invocation_id":"a"*32,
            "source_sha256":api._core().source_pins(), "unit_sha256":api.UNIT_SHA,
            "producer_enrollment_public":metadata,
            "producer_enrollment_raw_sha256":api.sha(api._core().canonical(metadata)+b"\n"),
            "producer_enrollment_canonical_sha256":api.sha(api._core().canonical(metadata)),
            "journal":{"device":8, "inode":200, "bytes":0, "uid":999, "gid":987, "mode":0o600, "fd":7}}

    def fake_clock_type(self):
        timer = self.timer
        class SyntheticClock:
            def __init__(obj, connection, asset, boot, directory, reference_clock_id, **kwargs):
                obj.asset, obj.boot, obj.directory, obj.reference = asset, boot, Path(directory), reference_clock_id
                obj.directory.mkdir(); obj.samples, obj.capsules = [], []
            def sample(obj):
                timer.sleep(.001); point = timer.ns/1e9
                obj.samples.append({"reference_before_epoch":point, "native_epoch":point, "reference_after_epoch":point})
            def capsule(obj):
                samples = obj.samples[:2]+([obj.samples[-1]] if len(obj.samples)>2 else [])
                raw = clock.canonical({"schema_version":1, "asset_id":obj.asset, "boot_id":obj.boot,
                    "method":"reference-bracketed-native-clock", "samples":samples,
                    "valid_raw_start_epoch":samples[0]["native_epoch"], "valid_raw_end_epoch":samples[-1]["native_epoch"]})+b"\n"
                receipt = clock.canonical({"schema_version":3, "kind":"independent_api_v3_clock_acquisition",
                    "asset_id":obj.asset, "boot_id":obj.boot, "reference_clock_id":obj.reference,
                    "sha256":clock.sha(raw), "bytes":len(raw), "reference_before_epoch":timer.ns/1e9,
                    "reference_received_epoch":timer.ns/1e9, "qpc_duration_ns":0})+b"\n"
                index = len(obj.capsules); clock.durable_write(obj.directory/("clock-%03d.json"%index),raw)
                clock.durable_write(obj.directory/("clock-receipt-%03d.json"%index),receipt)
                obj.capsules.append((raw,receipt)); return raw,receipt
            def close(obj): pass
        return SyntheticClock

    def capture(self, enrollment, metadata, connections, folder):
        index = len(self.calls); self.calls.append(self.timer.perf())
        if index == self.delay_capture_at:
            self.timer.sleep(3)
        if index == 1 or (index == 0 and self.dirty_baseline):
            self.fixture.fixture.request()
        value = self.fixture.capture(received=self.timer.ns/1e9)
        value["source_read_before_epoch_ns"] = value["source_read_after_epoch_ns"] = self.timer.ns
        raw = api.canonical(value)
        receipt = api.canonical({"schema_version":3, "kind":api.RECEIPT_KIND,
            "reference_clock_id":self.config.reference_clock_id, "asset_id":"INTERNAL", "boot_id":self.source["boot_id"],
            "sha256":api.sha(raw), "bytes":len(raw), "reference_before_epoch":self.timer.ns/1e9,
            "reference_received_epoch":self.timer.ns/1e9, "qpc_duration_ns":0})+b"\n"
        clock.durable_write(folder/"capture.json",raw); clock.durable_write(folder/"receipt.json",receipt)
        if index == self.capture_failure_at:
            raise ValueError("synthetic_post_receipt_transport_failure")
        return raw,receipt

    def run_collection(self, *, callback=True):
        def ready(value): self.ready.append(value); return {"fixture_client_finished":True}
        with patch.object(collection, "ActualClockChannel", self.fake_clock_type()), \
             patch.object(api, "collect_root_prefix_v3", side_effect=self.capture):
            return collection.collect_api_development_v4(self.source_path, expected_source_sha256=self.source_sha,
                connections=[("SOC",Connection()),("INTERNAL",Connection())], config=self.config,
                policy_raw=self.policy, expected_policy_sha256=clock.sha(self.policy), output_directory=self.root/"collection",
                on_ready_callback=ready if callback else None, wall_ns=self.timer.wall,
                perf_counter=self.timer.perf, sleep=self.timer.sleep)

    def test_complete_40_poll_series_41_capsules_genuine_typed_verifier_and_first_receipt(self):
        outcome = self.run_collection()
        self.assertEqual(outcome.status,"complete_API_V4_acquisition_pending_independent_verification")
        self.assertEqual(len(self.calls),40)
        self.assertTrue(all(abs(point-self.calls[0]-2*index)<1e-8 for index,point in enumerate(self.calls)))
        self.assertEqual(len(self.ready),1)
        self.assertGreaterEqual(self.ready[0]["last_scheduled_capture_epoch"]-self.ready[0]["ready_reference_epoch"],77)
        batch = collection.verify_api_development_collection_v4(outcome.directory,
            expected_artifact_inventory_sha256=outcome.artifact_inventory_sha256,
            expected_admission_inventory_sha256=outcome.admission_inventory_sha256,
            expected_profile_sha256=outcome.profile_sha256, expected_policy_sha256=clock.sha(self.policy))
        self.assertIs(type(batch),api.VerifiedAPIBatchV3)
        record = batch.authorized_record()
        self.assertEqual(record["raw_acquisition_count"],40)
        self.assertEqual(record["all_record_count"],1)
        self.assertLess(record["events"][0]["raw_receipt_epoch"],self.calls[-1])
        accounting = json.loads((outcome.directory/"attempt-accounting.json").read_bytes())
        self.assertEqual(accounting["clock_capsules"],41)

    def test_failed_raw_poll_and_post_failure_clock_survive_no_retry_or_launch_repeat(self):
        self.capture_failure_at = 2
        outcome = self.run_collection()
        self.assertEqual(outcome.status,"HOLD"); self.assertEqual(len(self.calls),3)
        self.assertEqual(len(self.ready),1)
        self.assertTrue((outcome.directory/"poll-002/capture.json").is_file())
        accounting = json.loads((outcome.directory/"attempt-accounting.json").read_bytes())
        self.assertEqual(accounting["attempts"][2]["status"],"failed")
        self.assertTrue(accounting["attempts"][2]["post_failure_clock_retained"])
        self.assertEqual(accounting["attempts"][3]["status"],"not_attempted_after_HOLD")
        self.assertEqual(accounting["clock_capsules"],4)

    def test_dirty_live_baseline_never_releases_client_even_if_witness_said_empty(self):
        self.dirty_baseline = True
        outcome = self.run_collection()
        self.assertEqual(outcome.status,"HOLD"); self.assertFalse(self.ready)
        self.assertEqual(len(self.calls),1)

    def test_producer_reuse_and_policy_drift_refuse_before_network(self):
        source = copy.deepcopy(self.config)
        object.__setattr__(source,"prior_producer_ids",(self.source["producer_id"],))
        with self.assertRaisesRegex(ValueError,"unused_producer"):
            collection.load_actual_empty_source(self.source_path,self.source_sha,source)
        policy = json.loads(self.policy); policy["poll_count"] = 35
        raw = clock.canonical(policy)
        with self.assertRaisesRegex(ValueError,"new_policy_version"):
            collection.CollectionPolicyV4.from_bytes(raw,clock.sha(raw))
        policy = json.loads(self.policy); policy["schema_version"] = 4.0; raw=clock.canonical(policy)
        with self.assertRaises(ValueError): collection.CollectionPolicyV4.from_bytes(raw,clock.sha(raw))

    def test_full_artifact_inventory_rejects_raw_tamper(self):
        outcome = self.run_collection(callback=False)
        path=outcome.directory/"poll-001/capture.json"; path.write_bytes(path.read_bytes()+b" ")
        with self.assertRaisesRegex(ValueError,"artifacts_changed"):
            collection.verify_api_development_collection_v4(outcome.directory,
                expected_artifact_inventory_sha256=outcome.artifact_inventory_sha256,
                expected_admission_inventory_sha256=outcome.admission_inventory_sha256,
                expected_profile_sha256=outcome.profile_sha256, expected_policy_sha256=clock.sha(self.policy))

    def test_cadence_overrun_marks_missed_poll_without_catchup_or_interpolation(self):
        self.delay_capture_at=1
        outcome=self.run_collection()
        self.assertEqual(outcome.status,"HOLD"); self.assertEqual(len(self.calls),2)
        accounting=json.loads((outcome.directory/"attempt-accounting.json").read_bytes())
        self.assertEqual(accounting["attempts"][2]["status"],"missed_no_catchup")
        self.assertEqual(accounting["attempts"][3]["status"],"not_attempted_after_HOLD")
        self.assertFalse((outcome.directory/"poll-002").exists())

    def test_cumulative_series_budget_refusal_retains_current_raw_poll(self):
        original=api.DurableAPIAcquisitionSeriesV3
        def almost_full(directory,enrollment):
            series=original(directory,enrollment)
            series._bytes=128*1024*1024-1
            return series
        with patch.object(api,"DurableAPIAcquisitionSeriesV3",side_effect=almost_full):
            outcome=self.run_collection()
        self.assertEqual(outcome.status,"HOLD"); self.assertEqual(len(self.calls),1)
        self.assertFalse(self.ready)
        self.assertTrue((outcome.directory/"poll-000/capture.json").is_file())
        self.assertTrue((outcome.directory/"poll-000/receipt.json").is_file())
        accounting=json.loads((outcome.directory/"attempt-accounting.json").read_bytes())
        self.assertIn("byte_capacity",accounting["attempts"][0]["reason"])

    def test_wrong_host_pin_refuses_before_remote_clock_or_output(self):
        self.config.expected_host_key_fingerprints["INTERNAL"]="SHA256:"+"B"*43
        with patch.object(collection,"ActualClockChannel")as start:
            with self.assertRaisesRegex(ValueError,"host_key_differs"):
                collection.collect_api_development_v4(self.source_path,expected_source_sha256=self.source_sha,
                    connections=[("SOC",Connection()),("INTERNAL",Connection())],config=self.config,
                    policy_raw=self.policy,expected_policy_sha256=clock.sha(self.policy),output_directory=self.root/"blocked")
        start.assert_not_called(); self.assertFalse((self.root/"blocked").exists())


if __name__ == "__main__": unittest.main()
