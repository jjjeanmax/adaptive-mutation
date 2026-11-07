"""Software-only signed native fixtures; no real capture, actor or accuracy claim."""
import ast
import copy
from dataclasses import asdict, replace
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import threading
import unittest
from unittest.mock import patch

LAB = Path(__file__).resolve().parents[1]
OPERATOR = LAB/"deployment/eve-ng-operator"
sys.path.insert(0, str(OPERATOR))
import native_clock_channel_v4 as clock
import native_development_collection_v4 as collection

spec = importlib.util.spec_from_file_location("native_collection_V4_signed_fixtures", LAB/"tests/test_native_v3_proof.py")
signed = importlib.util.module_from_spec(spec); spec.loader.exec_module(signed)
capture, evidence = collection.native_providers()
T = signed.T


class Timer:
    def __init__(self): self.ns = round((T-.2)*1e9); self.lock = threading.Lock()
    def wall(self): return self.ns
    def perf(self): return self.ns/1e9
    def sleep(self, seconds):
        with self.lock: self.ns += max(1, round(seconds*1e9))


class ClockConnection:
    def __init__(self, timer, boot):
        self.timer, self.boot = timer, boot
        self.output, self.sent, self.closed = [], [], False
        self.channel = self; self.stderr = io.BytesIO()
    def exec_command(self, command, **kwargs):
        self.command = command; self.output.append(b'{"status":"clock_loop_ready"}\n')
        return self, self, self.stderr
    def makefile(self, mode): return self
    def write(self, text):
        value = json.loads(text); self.sent.append(value)
        if "query_id" in value:
            self.timer.sleep(.02)
            self.output.append(clock.canonical({"query_id":value["query_id"], "native_epoch":self.timer.perf(),
                "native_monotonic_ns":self.timer.wall(), "boot_id":self.boot})+b"\n")
    def flush(self): pass
    def shutdown_write(self): pass
    def readline(self, limit): return self.output.pop(0)[:limit]
    def read(self, limit): return b""
    def recv_exit_status(self): return 0
    def close(self): self.closed = True


class NativeClockV4Tests(unittest.TestCase):
    def test_unchanged_wire_genuine_native_receipt_and_32_capsule_limit(self):
        tree = ast.parse((LAB/"deployment/native-state-sensor/native_pilot_operator.py").read_bytes())
        original = next(ast.literal_eval(n.value) for n in tree.body if isinstance(n, ast.Assign)
            and any(isinstance(x, ast.Name) and x.id == "CLOCK_LOOP" for x in n.targets))
        self.assertEqual(clock.CLOCK_LOOP, original)
        with tempfile.TemporaryDirectory() as temp:
            timer = Timer(); connection = ClockConnection(timer, "fixture-boot")
            channel = clock.ActualClockChannel(connection, "DMZ", "fixture-boot", Path(temp)/"clock",
                "fixture-clock", wall_ns=timer.wall, perf_ns=timer.wall)
            channel.sample(); channel.sample(); channel.capsule()
            for _ in range(31): channel.sample(); channel.capsule()
            self.assertEqual(len(channel.capsules), 32)
            self.assertEqual(json.loads(channel.capsules[0][1])["kind"], "independent_native_v3_clock_acquisition")
            channel.sample()
            with self.assertRaisesRegex(ValueError, "capacity"): channel.capsule()
            channel.close(); self.assertTrue(connection.closed)

    def test_prospective_policy_preserves_native_limits_and_rejects_schedule_drift(self):
        policy = collection.NativeCollectionPolicyV4().validate()
        self.assertEqual(policy.expected_clock_capsules_per_asset, 26)
        self.assertEqual((policy.poll_count-1)*policy.poll_period_seconds, 48)
        self.assertEqual(policy.source_epoch_max_seconds, 60)
        with self.assertRaisesRegex(ValueError, "new_policy_version"): replace(policy, poll_count=40).validate()
        with self.assertRaisesRegex(ValueError, "new_policy_version"): replace(policy, source_epoch_max_seconds=80).validate()
        raw = clock.canonical(asdict(policy))+b"\n"
        self.assertEqual(collection.NativeCollectionPolicyV4.from_bytes(raw, clock.sha(raw)), policy)
        with self.assertRaisesRegex(ValueError, "pin_changed"):
            collection.NativeCollectionPolicyV4.from_bytes(raw+b" ", clock.sha(raw))


class Controller:
    def __init__(self): self.released = 0; self.aborted = 0; self.finished = 0
    def clock_sample(self, query_id): return {"accepted":True, "query_id":query_id}
    def start(self): return {"kind":"fixture_owned_barrier"}
    def release(self, ready):
        self.released += 1; self.ready = ready
        return {"kind":"fixture_owned_release", "run_id":ready["run_id"]}
    def finish(self): self.finished += 1; return {"exit_code":0, "complete":True}
    def abort_barrier(self): self.aborted += 1; return {"owned_cleanup":True}


class NativeCollectionV4Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): signed.NativeV3ProofTests.setUpClass()
    @classmethod
    def tearDownClass(cls): signed.NativeV3ProofTests.tearDownClass()
    def setUp(self):
        self.f = signed.NativeV3ProofTests("runTest"); self.f.setUp(); self.addCleanup(self.f.doCleanups)
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.timer = Timer(); self.controller = Controller()
        self.sources = {}
        for asset in collection.ASSETS:
            binding = self.f.snapshot(asset)["listener_binding"]
            source = self.f.profile["native_delegated_admission_v3"]["sources"][asset]
            self.sources[asset] = {k:source[k] for k in
                ("asset_id", "boot_id", "producer_id", "context_enrollment_raw_sha256", "source_sha256")}
            self.sources[asset].update(listener_pid=binding["pid"], listener_start_ticks=binding["start_ticks"],
                                       invocation_id=binding["invocation_id"])
        value = {"status":"both_native_listeners_ACTUAL_verified", "actual_expected_sources":self.sources,
            "reference_capture_unit_inactive":True, "native_context_activity_not_after_epoch":T+1000}
        self.source_raw = clock.canonical(value)+b"\n"; self.source = self.root/"source.json"
        self.source.write_bytes(self.source_raw)
        self.policy_raw = clock.canonical(asdict(collection.NativeCollectionPolicyV4()))+b"\n"
        self.config = collection.NativeCollectionConfigV4("fixture-V4", "DEV-fixture", "fixture-clock",
            {asset:"SHA256:"+"A"*43 for asset in collection.ASSETS})
        self.connections = {asset:ClockConnection(self.timer, self.f.boots[asset]) for asset in collection.ASSETS}
        self.calls = {asset:0 for asset in collection.ASSETS}
        self.fail_poll = None; self.overrun = False

    def baseline(self, connection, expected, folder, wall_ns, perf_ns):
        folder.mkdir(); asset = expected["asset_id"]
        self.f.profile["native_delegated_admission_v3"]["sources"][asset]["source_start_epoch"] = self.timer.perf()
        value = {"kind":"actual_native_DEVELOPMENT_V4_source_baseline",
            "source":self.f.profile["native_delegated_admission_v3"]["sources"][asset],
            "listener_binding":self.f.snapshot(asset)["listener_binding"]}
        clock.durable_write(folder/"reply.raw", clock.canonical(value)+b"\n")
        return value

    def poll(self, query, connection, *, expected_host_key_fingerprint, reference_clock_id, output_directory):
        asset = query["asset_id"]; index = self.calls[asset]; self.calls[asset] += 1
        now = self.timer.perf()
        value = self.f.snapshot(asset, journal=[] if index == 0 else None, audit=b"" if index == 0 else None)
        value["source_start_epoch"] = query["source_start_epoch"]
        value["read_started_epoch"] = value["read_completed_epoch"] = now
        value["read_started_monotonic_ns"] = value["read_completed_monotonic_ns"] = round((1000+now-T)*1e9)
        raw = clock.canonical(value)+b"\n"
        receipt = clock.canonical({"schema_version":3, "kind":capture.RECEIPT_KIND, "asset_id":asset,
            "boot_id":self.f.boots[asset], "reference_clock_id":reference_clock_id, "sha256":clock.sha(raw),
            "bytes":len(raw), "reference_before_epoch":now, "reference_received_epoch":now,
            "qpc_duration_ns":0})+b"\n"
        clock.durable_write(output_directory/"capture.json", raw)
        clock.durable_write(output_directory/"receipt.json", receipt)
        if self.overrun and index == 0: self.timer.sleep(3)
        if self.fail_poll == (asset, index): raise ValueError("constructed_transport_failure_after_first_receipt")
        return raw, receipt

    def collect(self):
        with patch.object(collection, "_validate_connections"), patch.object(collection, "actual_baseline", self.baseline), \
                patch.object(collection, "_collector", return_value=self.poll):
            return collection.collect_native_development_v4(self.source,
                expected_source_sha256=clock.sha(self.source_raw), connections=self.connections,
                config=self.config, policy_raw=self.policy_raw, expected_policy_sha256=clock.sha(self.policy_raw),
                output_directory=self.root/"capture", client_controller=self.controller,
                wall_ns=self.timer.wall, perf_ns=self.timer.wall, perf_counter=self.timer.perf, sleep=self.timer.sleep)

    def verify(self, result):
        return collection.verify_native_development_collection_v4(result.directory,
            expected_artifact_inventory_sha256=result.artifact_inventory_sha256,
            expected_admission_inventory_sha256=result.admission_inventory_sha256,
            expected_profile_sha256=result.profile_sha256, expected_policy_sha256=clock.sha(self.policy_raw))

    def test_fixed_50_signed_source_polls_replay_as_genuine_type_and_original_receipts(self):
        original_finish = self.controller.finish
        def finish_after_source_polls():
            self.assertEqual(self.calls, {"DMZ":25, "INTERNAL":25})
            return original_finish()
        self.controller.finish = finish_after_source_polls
        result = self.collect()
        if result.status == "HOLD": self.fail((result.directory/"result.json").read_text())
        batch = self.verify(result)
        self.assertIs(type(batch), evidence.VerifiedNativeV3Series)
        value = batch.authorized_record(); self.assertTrue(value["events"]); self.assertFalse(value["pending"])
        accounting = json.loads((result.directory/"attempt-accounting.json").read_bytes())
        self.assertEqual(accounting["clock_capsules"], {"DMZ":26, "INTERNAL":26})
        self.assertEqual(len(accounting["attempts"]), 50)
        self.assertEqual(self.controller.released, 1); self.assertEqual(self.controller.aborted, 0)
        manifest = json.loads((result.directory/"series/acquisition-series.json").read_bytes())
        self.assertEqual(len(manifest["entries"]), 50)
        receipts = [json.loads((result.directory/"series"/item["receipt"]).read_bytes())["reference_received_epoch"]
                    for item in manifest["entries"]]
        self.assertEqual(receipts, sorted(receipts))
        summary = collection.native_feasibility_summary_v4(batch)
        self.assertFalse(summary["same_child_two_inventory_two_read_observed"])
        self.assertFalse(summary["permissions_or_client_claims_used_as_state_GT"])

    def test_failed_poll_keeps_original_raw_and_first_receipt_no_retry(self):
        self.fail_poll = ("DMZ", 2); result = self.collect()
        self.assertEqual(result.status, "HOLD")
        self.assertEqual(self.calls, {"DMZ":3, "INTERNAL":3})
        self.assertTrue((result.directory/"poll-002-DMZ/capture.json").is_file())
        self.assertTrue((result.directory/"poll-002-DMZ/receipt.json").is_file())
        entries = json.loads((result.directory/"series/acquisition-series.json").read_bytes())["entries"]
        self.assertEqual(len(entries), 6)
        self.assertEqual(self.controller.released, 1); self.assertEqual(self.controller.aborted, 1)
        with self.assertRaisesRegex(ValueError, "incomplete_native"): self.verify(result)

    def test_fixed_cadence_overrun_holds_without_catchup(self):
        self.overrun = True; result = self.collect()
        self.assertEqual(result.status, "HOLD")
        self.assertEqual(self.calls, {"DMZ":1, "INTERNAL":1})
        self.assertEqual(self.controller.released, 1)
        self.assertIn("no_catchup", (result.directory/"result.json").read_text())

    def test_unmatched_initial_native_source_proof_never_releases_client(self):
        original = self.sources["DMZ"]["listener_pid"]
        self.sources["DMZ"]["listener_pid"] = original+1
        self.source_raw = clock.canonical({"status":"both_native_listeners_ACTUAL_verified",
            "actual_expected_sources":self.sources, "reference_capture_unit_inactive":True,
            "native_context_activity_not_after_epoch":T+1000})+b"\n"
        self.source.write_bytes(self.source_raw)
        result = self.collect()
        self.assertEqual(result.status, "HOLD"); self.assertEqual(self.controller.released, 0)

    def test_full_seal_refuses_extra_artifact_and_receiver_remains_unmodified(self):
        result = self.collect()
        (result.directory/"unreviewed.json").write_bytes(b"{}")
        with self.assertRaisesRegex(ValueError, "extra_file"): self.verify(result)
        self.assertEqual(clock.sha((collection.NATIVE/"capture_v3.py").read_bytes()), collection.CAPTURE_SHA)
        self.assertEqual(clock.sha((collection.NATIVE/"evidence_v3.py").read_bytes()), collection.EVIDENCE_SHA)

    def test_same_child_summary_counts_real_two_inventory_and_two_read_in_one_sid(self):
        rows = self.f.native["INTERNAL"]
        for name, occurred in (("discovery_action", .9), ("fixture_read", .95)):
            row = copy.deepcopy(next(item for item in rows if item["operation"] == name))
            delta = occurred-(row["occurred_epoch"]-T)
            for key in list(row):
                if key.endswith("epoch"): row[key] += delta
                if key.endswith("monotonic_ns"): row[key] += round(delta*1e9)
            rows.append(row)
        self.f.journals["INTERNAL"] = self.f.journal("INTERNAL")
        self.f.audits["INTERNAL"] += self.f.syscall(63, 16, .896, pid=223, ppid=200)
        self.f.audits["INTERNAL"] += self.f.syscall(257, 17, .945, pid=223, ppid=200, exit=9,
            records=[("PATH", f'name="{signed.c.FIXTURE}" inode=99 dev=08:01')])
        self.f.audits["INTERNAL"] += self.f.syscall(0, 18, .946, pid=223, ppid=200,
            exit=self.f.fixture_bytes, extra="a0=9")
        batch = self.f.batch()
        summary = collection.native_feasibility_summary_v4(batch)
        self.assertTrue(summary["same_child_two_inventory_two_read_observed"])
        child = summary["internal_child_sessions"][0]
        self.assertEqual(child["entity"]["server_session_id"], "b"*64)
        self.assertEqual((child["inventory_count"], child["read_count"]), (2, 2))
        intervals = summary["evidence_delay_interval_seconds_by_source"]["INTERNAL"]
        self.assertTrue(all(item["lower"] <= item["upper"] for item in intervals))
        unlinked = self.f.batch(self.f.series([("INTERNAL", self.f.snapshot("INTERNAL"), T+2.1)]))
        no_parent = collection.native_feasibility_summary_v4(unlinked)
        self.assertFalse(no_parent["same_child_two_inventory_two_read_observed"])
        self.assertEqual(no_parent["internal_child_sessions"], [])


if __name__ == "__main__": unittest.main()
