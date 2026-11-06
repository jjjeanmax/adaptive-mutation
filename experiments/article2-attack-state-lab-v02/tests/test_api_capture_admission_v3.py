"""Signed artificial API/registry fixtures; no VM access or accuracy claims.

The raw root-PID/FD filesystem report is a constructed OS-boundary fixture.
These tests check refusal and composition, not remote attestation of a host.
"""
import base64
import copy
import hashlib
import importlib.util
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
import uuid

LAB = Path(__file__).resolve().parents[1]
V3 = LAB / "deployment/corporate-services-v3"
sys.path.insert(0, str(V3))
import api_capture_admission_v3 as admission
import request_response_correlation_v3 as core

_spec = importlib.util.spec_from_file_location("api_capture_v3_fixture", LAB / "deployment/corporate-services-v2/tests/test_api_v2.py")
fixtures = importlib.util.module_from_spec(_spec); _spec.loader.exec_module(fixtures)


class APICaptureAdmissionV3Tests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.V2Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.V2Tests.tearDownClass()

    def setUp(self):
        self.fixture = fixtures.V2Tests("runTest"); self.fixture.setUp()
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.folder = Path(self.temp.name)
        self.metadata = core.enrollment(self.fixture.meta)
        self.journal = core.DurableJournal(self.folder/"source", self.metadata); self.addCleanup(self.journal.close)
        self.fixture.app = core.make_app(self.fixture.store, self.journal, self.fixture.registry, self.metadata,
            authenticate=lambda name, password:name == "qa_a" and password == "fixture-correct", clock=lambda:101.)
        self.config = {"schema_version":3, "kind":admission.ENROLLMENT_KIND, "run_id":"fixture-run", "reference_clock_id":"fixture-clock",
            "run_origin_epoch":100., "observer_epoch_id":str(uuid.uuid4()), "source_boot_id":self.fixture.meta["boot_id"],
            "producer_enrollment_raw_sha256":core.sha((self.journal.directory/"producer-v3.json").read_bytes()),
            "provider_module_sha256":admission._MODULE_SHA, "reader_source_sha256":admission.sha(admission.reader_source()),
            "source_sha256":core.source_pins(), "unit_sha256":admission.UNIT_SHA, "issuer_id":self.fixture.registry.issuer_id,
            "public_key_sha256":self.fixture.pin, "transport":{"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":"SHA256:"+"A"*43}},
            "max_total_events":100, "max_total_bytes":1024*1024}

    def enrollment(self, **changes):
        config = copy.deepcopy(self.config); config.update(changes)
        profile = {"api_capture_admission_v3":config}
        return admission.verify_enrollment(profile, expected_profile_sha256=admission.sha(admission.canonical(profile)))

    def files(self):
        return {"producer-v3.json":(self.journal.directory/"producer-v3.json").read_bytes(),
            "requests-v3.jsonl":(self.journal.directory/"requests-v3.jsonl").read_bytes(),
            "registry.json":self.fixture.registry_raw, "issuer.pub":self.fixture.public}

    def capture(self, *, files=None, received=103.):
        files = self.files() if files is None else files
        old = self.fixture.meta
        folder = "/var/lib/lab02-api-v3/"+old["case_id"]+"/"+old["producer_id"]
        paths = {"correlation_v3":(admission.RELEASE+"/request_response_correlation_v3.py", admission.CORE_SHA),
            "entrypoint_v3":(admission.RELEASE+"/corporate_api_v3.py", admission.CLI_SHA), "unit":("/etc/systemd/system/"+admission.UNIT, admission.UNIT_SHA)}
        for key, filename in {"base":"corporate_api_base.py", "wrapper":"corporate_api_v2.py", "contract":"api_contract.py", "authz":"authz_context.py"}.items():
            paths["legacy_"+key] = (admission.RELEASE+"/legacy-v2/"+filename, core.LEGACY_PINS[key])
        paths.update({name:(folder+"/producer-v3.json" if name == "producer-v3.json" else admission.PUBLIC_PATHS[name], admission.sha(files[name]))
            for name in ("producer-v3.json", "registry.json", "issuer.pub")})
        custody = {name:{"path":path, "uid":999 if name == "producer-v3.json" else 0, "gid":987,
            "mode":0o600 if name == "producer-v3.json" else 0o640 if name in admission.PUBLIC_PATHS else 0o644,
            "device":8, "inode":100+i, "nlink":1, "bytes":len(files[name]) if name in files else 100, "sha256":digest}
            for i, (name, (path, digest)) in enumerate(paths.items())}
        binding = {"pid":old["pid"], "startticks":1000, "boot_id":old["boot_id"], "uid":999, "gid":987,
            "invocation_id":"a"*32, "journal_device":8, "journal_inode":200, "journal_uid":999, "journal_gid":987,
            "journal_mode":0o600, "writer_fd":7, "writer_flags":0o2001}
        value = {"schema_version":3, "kind":admission.CAPTURE_KIND, "asset_id":"INTERNAL", "binding":binding,
            "files_base64":{name:base64.b64encode(raw).decode() for name, raw in files.items()}, "custody":custody,
            "source_read_before_epoch_ns":102_000_000_000, "source_read_after_epoch_ns":102_000_000_000,
            "journal_observed_bytes":len(files["requests-v3.jsonl"]), "journal_size_after":len(files["requests-v3.jsonl"]),
            "retained_incomplete_tail_bytes":0, "complete_prefix_bytes":len(files["requests-v3.jsonl"])}
        return value

    def arguments(self, capture=None, *, received=103., clock_received=106.):
        value = self.capture() if capture is None else capture
        capture_raw = admission.canonical(value)
        clock_raw = admission.canonical({"schema_version":1, "asset_id":"INTERNAL", "boot_id":self.fixture.meta["boot_id"],
            "method":"reference-bracketed-native-clock", "samples":[{"reference_before_epoch":point, "native_epoch":point, "reference_after_epoch":point} for point in (100.,105.)],
            "valid_raw_start_epoch":100., "valid_raw_end_epoch":105.})
        def receipt(raw, when, kind):
            return admission.canonical({"schema_version":3, "kind":kind, "reference_clock_id":"fixture-clock", "asset_id":"INTERNAL",
                "boot_id":self.fixture.meta["boot_id"], "sha256":admission.sha(raw), "bytes":len(raw),
                "reference_before_epoch":when, "reference_received_epoch":when, "qpc_duration_ns":0})
        return [capture_raw, clock_raw, receipt(capture_raw, received, admission.RECEIPT_KIND), receipt(clock_raw, clock_received, "independent_api_v3_clock_acquisition")]

    def batch(self, enrollment, args=None):
        args = self.arguments() if args is None else args
        return self.series_batch(self.series(enrollment, [args]), args, enrollment)

    def test_real_signed_API_family_anonymous_and_rotated_sessions(self):
        first = self.fixture.request(); self.fixture.login(cookie=first["cookie"])
        enrolled = self.enrollment(); batch = self.batch(enrolled)
        records = [item.authorized_record() for item in admission.APIAsOfAdmissionV3(enrolled).ingest(batch, admitted_at_epoch=106.)]
        self.assertEqual(len(records), 2)
        self.assertNotEqual(records[0]["server_session_id"], records[1]["server_session_id"])
        self.assertTrue(all(record["kind"] == admission.KIND and record["source_epoch"]["asset_id"] == "INTERNAL" and record["target_scope_id"] == "DMZ.API" for record in records))
        self.assertTrue(all("api_fact" in record["payload"] and "native_fact" not in record["payload"] for record in records))
        self.assertIsNone(records[0]["origin_attribution"]["authentication_ref"])
        self.assertIsNotNone(records[1]["origin_attribution"]["authentication_ref"])
        self.assertFalse(any(record["physical_client_agent_proved"] for record in records))

    def test_failed_anonymous_login_retains_real_failure_not_authentication_success(self):
        self.fixture.request("/api/login", method="POST", body={"username":"qa_a", "password":"wrong"})
        enrolled = self.enrollment()
        record = admission.APIAsOfAdmissionV3(enrolled).ingest(self.batch(enrolled), admitted_at_epoch=106.)[0].authorized_record()
        self.assertIsNone(record["origin_attribution"]["authentication_ref"])
        self.assertEqual(record["payload"]["api_fact"]["authentication"]["result"], "failure")
        self.assertEqual(record["payload"]["api_fact"]["status"], 401)

    def test_sessionless_inventory_and_empty_source_never_fabricate_idle_q0(self):
        self.fixture.request("/healthz")
        enrolled = self.enrollment(); batch = self.batch(enrolled)
        self.assertEqual(batch.authorized_record()["all_record_count"], 1)
        self.assertEqual(batch.authorized_record()["sessionless_record_count"], 1)
        self.assertEqual(admission.APIAsOfAdmissionV3(enrolled).ingest(batch, admitted_at_epoch=106.), ())

    def test_prefix_replay_preserves_original_first_receipt_and_immutable_output(self):
        first = self.fixture.request(); enrolled = self.enrollment(); observer = admission.APIAsOfAdmissionV3(enrolled)
        item = observer.ingest(self.batch(enrolled), admitted_at_epoch=106.)[0]
        frozen = admission.canonical(item.authorized_record())
        self.fixture.login(cookie=first["cookie"])
        later = observer.ingest(self.batch(enrolled, self.arguments(received=110.)), admitted_at_epoch=110.)
        self.assertEqual(len(later), 1)
        self.assertEqual(item.authorized_record()["raw_receipt_epoch"], 103.)
        self.assertEqual(later[0].authorized_record()["raw_receipt_epoch"], 110.)
        self.assertEqual(admission.canonical(item.authorized_record()), frozen)
        self.assertEqual(observer.ingest(self.batch(enrolled, self.arguments(received=111.)), admitted_at_epoch=111.), ())

    def test_deterministic_stream_and_bytes_across_offline_observers(self):
        self.fixture.request(); enrolled = self.enrollment(); batch = self.batch(enrolled)
        left, right = admission.APIAsOfAdmissionV3(enrolled), admission.APIAsOfAdmissionV3(enrolled)
        self.assertEqual(left.admission_stream_id, right.admission_stream_id)
        self.assertEqual([item.authorized_record() for item in left.ingest(batch, admitted_at_epoch=106.)],
                         [item.authorized_record() for item in right.ingest(batch, admitted_at_epoch=106.)])
        with self.assertRaisesRegex(admission.AdmissionError, "durable_epoch"):
            admission.APIAsOfAdmissionV3(enrolled, mode="live")

    def test_new_kind_cannot_relabel_old_capture_or_native_bytes(self):
        self.fixture.request(); enrolled = self.enrollment()
        for old in ("root_readonly_api_complete_line_chunk_r08b", "native_proof_complete_event_v3"):
            value = self.capture(); value["kind"] = old
            with self.assertRaisesRegex(admission.AdmissionError, "new_root_api_capture_kind"):
                self.batch(enrolled, self.arguments(value))

    def test_exact_PID_FD_unit_and_file_custody_refusals(self):
        self.fixture.request(); enrolled = self.enrollment()
        changes = [("binding", "pid", 999), ("binding", "writer_flags", 1), ("binding", "journal_uid", 62020),
                   ("custody", "unit", {"sha256":"0"*64}), ("custody", "producer-v3.json", {"nlink":2}),
                   ("custody", "registry.json", {"path":"/tmp/registry.json"})]
        for section, key, replacement in changes:
            with self.subTest(section=section, key=key):
                value = self.capture()
                if section == "custody":value[section][key].update(replacement)
                else:value[section][key] = replacement
                with self.assertRaises(admission.AdmissionError):self.batch(enrolled, self.arguments(value))

    def test_external_inventory_and_profile_pins_are_not_capture_flags(self):
        self.fixture.request(); enrolled = self.enrollment()
        with self.assertRaisesRegex(admission.AdmissionError, "inventory_pin"):
            admission.verify_api_capture_v3(*self.arguments(), enrolled, expected_input_inventory_sha256="0"*64)
        with self.assertRaisesRegex(admission.AdmissionError, "protected_api_factory"):
            admission.AdmittedAPIEventV3({"verified":True})
        with self.assertRaisesRegex(admission.AdmissionError, "protected_api_batch"):
            admission.APIAsOfAdmissionV3(enrolled).ingest({"verified":True}, admitted_at_epoch=106.)
        profile = {"api_capture_admission_v3":self.config}
        with self.assertRaisesRegex(admission.AdmissionError, "profile_pin"):
            admission.verify_enrollment(profile, expected_profile_sha256="0"*64)

    def test_physical_clock_namespace_and_future_proof_refused(self):
        self.fixture.request(); enrolled = self.enrollment()
        args = self.arguments(); clock = json.loads(args[1]); clock["asset_id"] = "DMZ.API"; args[1] = admission.canonical(clock)
        with self.assertRaisesRegex(admission.AdmissionError, "physical_server_clock"):
            self.batch(enrolled, args)
        batch = self.batch(enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "not_available"):
            admission.APIAsOfAdmissionV3(enrolled).ingest(batch, admitted_at_epoch=105.)

    def test_incomplete_or_changed_chain_and_forged_context_fail_core_verification(self):
        self.fixture.request(); enrolled = self.enrollment()
        files = self.files(); files["requests-v3.jsonl"] = files["requests-v3.jsonl"][:-1]
        with self.assertRaises(ValueError):self.batch(enrolled, self.arguments(self.capture(files=files)))
        files = self.files(); row = json.loads(files["requests-v3.jsonl"])
        row["api_record_v2"]["authorization"]["http"]["available"] = True
        files["requests-v3.jsonl"] = admission.canonical(row)+b"\n"
        with self.assertRaises(ValueError):self.batch(enrolled, self.arguments(self.capture(files=files)))

    def test_source_prefix_truncation_halts_without_eviction_or_retiming(self):
        first = self.fixture.request(); enrolled = self.enrollment(); shorter = self.batch(enrolled)
        self.fixture.login(cookie=first["cookie"]); longer = self.batch(enrolled)
        observer = admission.APIAsOfAdmissionV3(enrolled); observer.ingest(longer, admitted_at_epoch=106.)
        with self.assertRaisesRegex(admission.AdmissionError, "truncation"):
            observer.ingest(shorter, admitted_at_epoch=107.)
        with self.assertRaisesRegex(admission.AdmissionError, "halted"):
            observer.ingest(longer, admitted_at_epoch=108.)

    def test_bounded_capacity_counts_sessionless_records(self):
        self.fixture.request("/healthz"); self.fixture.request("/healthz"); enrolled = self.enrollment(max_total_events=1)
        observer = admission.APIAsOfAdmissionV3(enrolled)
        with self.assertRaisesRegex(admission.AdmissionError, "capacity"):
            observer.ingest(self.batch(enrolled), admitted_at_epoch=106.)

    def test_reader_source_compiles_and_query_uses_exact_new_source(self):
        compile(admission.reader_source(), "<offline-root-reader>", "exec")
        query = admission.reader_request(self.metadata, self.enrollment())
        self.assertEqual(query["producer_id"], self.fixture.meta["producer_id"])
        self.assertEqual(query["unit_sha256"], admission.UNIT_SHA)
        self.assertNotIn("client_ledger", query)

    def series(self, enrolled, arguments):
        root = self.folder/("series-"+str(uuid.uuid4()))
        recorder = admission.DurableAPIAcquisitionSeriesV3(root, enrolled)
        for args in arguments:recorder.append(args[0], args[2])
        recorder.finalize()
        return {path.name:path.read_bytes() for path in root.iterdir()}

    def series_batch(self, files, args, enrolled, additional_clock_pairs=()):
        inventory = {name:admission.sha(raw) for name,raw in files.items()}
        inventory.update({"clock.json":admission.sha(args[1]), "clock-receipt.json":admission.sha(args[3])})
        for ordinal, pair in enumerate(additional_clock_pairs, 1):
            inventory.update({"clock-extra-%04d.json"%ordinal:admission.sha(pair[0]), "clock-receipt-extra-%04d.json"%ordinal:admission.sha(pair[1])})
        return admission.verify_api_capture_series_v3(files, args[1], args[3], enrolled,
            expected_input_inventory_sha256=admission.sha(admission.canonical(inventory)), additional_clock_pairs=additional_clock_pairs)

    def test_series_keeps_raw_first_receipt_when_clock_completes_after_multiple_polls(self):
        first = self.fixture.request(); enrolled = self.enrollment(); initial = self.arguments(received=103., clock_received=110.)
        self.fixture.login(cookie=first["cookie"])
        latest = self.arguments(received=108., clock_received=110.)
        files = self.series(enrolled, [initial, latest]); batch = self.series_batch(files, latest, enrolled)
        records = [item.authorized_record() for item in admission.APIAsOfAdmissionV3(enrolled).ingest(batch, admitted_at_epoch=110.)]
        self.assertEqual([row["raw_receipt_epoch"] for row in records], [103.,108.])
        self.assertEqual([row["proof_complete_epoch"] for row in records], [110.,110.])
        self.assertEqual(records[0]["payload"]["root_capture_sha256"], admission.sha(initial[0]))
        self.assertEqual(records[1]["payload"]["root_capture_sha256"], admission.sha(latest[0]))
        self.assertNotEqual(records[0]["payload"]["raw_receipt_sha256"], records[1]["payload"]["raw_receipt_sha256"])

    def test_series_missing_poll_and_nonmonotonic_receipts_refused(self):
        self.fixture.request(); enrolled = self.enrollment()
        first, second = self.arguments(received=103.), self.arguments(received=104.)
        files = self.series(enrolled, [first, second]); del files["capture-00001.json"]
        with self.assertRaisesRegex(admission.AdmissionError, "missing_or_reordered"):
            self.series_batch(files, second, enrolled)
        files = self.series(enrolled, [second, first])
        with self.assertRaisesRegex(admission.AdmissionError, "clock_regression"):
            self.series_batch(files, first, enrolled)

    def test_clock_series_preserves_earliest_supported_proof_availability(self):
        first = self.fixture.request(); enrolled = self.enrollment(); initial = self.arguments(received=103., clock_received=106.)
        self.fixture.login(cookie=first["cookie"])
        capture = self.capture(); capture["source_read_before_epoch_ns"] = capture["source_read_after_epoch_ns"] = 112_000_000_000
        latest = self.arguments(capture, received=113.)
        clock = json.loads(initial[1]); clock["valid_raw_end_epoch"] = 115.
        clock["samples"][1] = {"reference_before_epoch":115., "native_epoch":115., "reference_after_epoch":115.}
        clock_raw = admission.canonical(clock)
        receipt = json.loads(initial[3]); receipt.update(sha256=admission.sha(clock_raw), bytes=len(clock_raw), reference_before_epoch=116., reference_received_epoch=116.)
        second_pair = (clock_raw, admission.canonical(receipt))
        series = self.series(enrolled, [initial, latest])
        batch = self.series_batch(series, initial, enrolled, [second_pair])
        records = [item.authorized_record() for item in admission.APIAsOfAdmissionV3(enrolled).ingest(batch, admitted_at_epoch=116.)]
        self.assertEqual([row["raw_receipt_epoch"] for row in records], [103.,113.])
        self.assertEqual([row["proof_complete_epoch"] for row in records], [106.,116.])
        self.assertEqual(records[0]["payload"]["clock_sha256"], admission.sha(initial[1]))
        self.assertEqual(records[1]["payload"]["clock_sha256"], admission.sha(clock_raw))

    def test_standalone_snapshot_is_diagnostic_and_cannot_bypass_series_boundary(self):
        self.fixture.request(); enrolled = self.enrollment(); args = self.arguments()
        inventory = {name:admission.sha(raw) for name,raw in zip(("capture.json", "clock.json", "receipt.json", "clock-receipt.json"), args)}
        diagnostic = admission.verify_api_capture_v3(*args, enrolled, expected_input_inventory_sha256=admission.sha(admission.canonical(inventory)))
        self.assertIs(type(diagnostic), admission.VerifiedAPICaptureDiagnosticV3)
        with self.assertRaisesRegex(admission.AdmissionError, "protected_api_batch"):
            admission.APIAsOfAdmissionV3(enrolled).ingest(diagnostic, admitted_at_epoch=106.)

    def test_series_retains_invalid_raw_poll_before_semantic_refusal(self):
        self.fixture.request(); enrolled = self.enrollment(); args = self.arguments()
        files = self.series(enrolled, [[b"broken-source", args[1], args[2], args[3]]])
        self.assertEqual(files["capture-00001.json"], b"broken-source")
        with self.assertRaises((ValueError, admission.AdmissionError)):
            self.series_batch(files, args, enrolled)

    def test_late_revelation_of_omitted_earlier_raw_receipt_halts_without_rewriting(self):
        self.fixture.request(); enrolled = self.enrollment(); observer = admission.APIAsOfAdmissionV3(enrolled)
        late = observer.ingest(self.batch(enrolled, self.arguments(received=110.)), admitted_at_epoch=110.)[0]
        frozen = admission.canonical(late.authorized_record())
        earlier = self.arguments(received=103.)
        series = self.series(enrolled, [earlier, self.arguments(received=110.)])
        with self.assertRaisesRegex(admission.AdmissionError, "earlier_raw_acquisition_omitted"):
            observer.ingest(self.series_batch(series, earlier, enrolled), admitted_at_epoch=111.)
        self.assertEqual(admission.canonical(late.authorized_record()), frozen)

    def test_collector_checks_actual_transport_key_and_retains_reply_before_parse(self):
        key_bytes = b"synthetic-SSH-server-key"
        pin = "SHA256:"+base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        class Key:
            def asbytes(self):return key_bytes
        class Transport:
            def is_active(self):return True
            def is_authenticated(self):return True
            def get_remote_server_key(self):return Key()
        class Channel:
            def shutdown_write(self):pass
            def recv_exit_status(self):return 0
            def makefile(self, mode):
                if mode != "rb":raise AssertionError("binary original receipt required")
                return self.stdout
        class Input(io.StringIO):
            channel = Channel()
        class Output(io.BytesIO):
            channel = Channel()
        class Connection:
            calls = 0
            def get_transport(self):return Transport()
            def exec_command(self, command, timeout):
                self.calls += 1
                output = Output(b"broken-original-source"); output.channel.stdout = output
                return Input(), output, Output(b"")
        connection = Connection(); folder = self.folder/"acquired"; folder.mkdir()
        with self.assertRaisesRegex(admission.AdmissionError, "host_key_mismatch"):
            admission.collect_root_prefix_v3(self.enrollment(), self.metadata, [("INTERNAL",connection)], folder)
        self.assertEqual(connection.calls, 0)
        enrolled = self.enrollment(transport={"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":pin}})
        fsynced = []; real_sync = __import__("os").fsync
        def sync(descriptor):fsynced.append(descriptor); return real_sync(descriptor)
        with patch("os.fsync", side_effect=sync):
            with self.assertRaises(ValueError):
                admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",connection)], folder)
        self.assertEqual((folder/"capture.json").read_bytes(), b"broken-original-source")
        receipt = json.loads((folder/"receipt.json").read_bytes())
        self.assertEqual(receipt["sha256"], admission.sha(b"broken-original-source"))
        self.assertGreaterEqual(receipt["qpc_duration_ns"], 0)
        self.assertGreaterEqual(len(fsynced), 3)
        self.assertTrue((folder/"acquisition-outcome.json").is_file())

    def test_raw_receipt_precedes_delayed_stderr_and_exit_completion(self):
        key_bytes = b"synthetic-clock-route-key"
        pin = "SHA256:"+base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        class Key:
            def asbytes(self):return key_bytes
        class Transport:
            def is_active(self):return True
            def is_authenticated(self):return True
            def get_remote_server_key(self):return Key()
        class Channel:
            def shutdown_write(self):pass
            def recv_exit_status(self):return 0
            def makefile(self, mode):
                if mode != "rb":raise AssertionError("binary original receipt required")
                return self.stdout
        class Input(io.StringIO):channel = Channel()
        class Output(io.BytesIO):channel = Channel()
        class Connection:
            def get_transport(self):return Transport()
            def exec_command(self, command, timeout):
                output = Output(b"broken-raw-source\n"); output.channel.stdout = output
                return Input(), output, Output(b"")
        enrolled = self.enrollment(transport={"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":pin}})
        folder = self.folder/"delayed-outcome"; folder.mkdir()
        with patch("time.time", side_effect=[100.,103.,110.]), patch("time.perf_counter_ns", side_effect=[0,3_000_000_000,10_000_000_000]):
            with self.assertRaises(ValueError):
                admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",Connection())], folder)
        receipt = json.loads((folder/"receipt.json").read_bytes())
        outcome = json.loads((folder/"acquisition-outcome.json").read_bytes())
        self.assertEqual(receipt["reference_received_epoch"], 103.)
        self.assertEqual(receipt["qpc_duration_ns"], 3_000_000_000)
        self.assertEqual(outcome["outcome_reference_received_epoch"], 110.)

    def test_raw_and_receipt_are_durable_before_later_channel_failure(self):
        import os
        key_bytes = b"synthetic-durable-receipt-route-key"
        pin = "SHA256:"+base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        raw = admission.canonical(self.capture())+b"\n"
        enrolled = self.enrollment(transport={"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":pin}})
        class Key:
            def asbytes(self):return key_bytes
        class Transport:
            def is_active(self):return True
            def is_authenticated(self):return True
            def get_remote_server_key(self):return Key()
        real_sync = os.fsync
        for failure in ("remainder", "stderr", "exit", None):
            with self.subTest(failure=failure):
                folder = self.folder/("durable-before-"+str(failure)); folder.mkdir()
                waits, durable = [], set()
                def sync(descriptor):
                    real_sync(descriptor)
                    info = os.fstat(descriptor); durable.add((info.st_dev,info.st_ino))
                def wait(stage):
                    waits.append(stage)
                    self.assertEqual((folder/"capture.json").read_bytes(), raw)
                    receipt = json.loads((folder/"receipt.json").read_bytes())
                    self.assertEqual(receipt["reference_received_epoch"], 103.)
                    self.assertEqual(receipt["sha256"], admission.sha(raw))
                    self.assertEqual(receipt["qpc_duration_ns"], 3_000_000_000)
                    for path in (folder/"capture.json", folder/"receipt.json"):
                        info = path.stat(); self.assertIn((info.st_dev,info.st_ino), durable)
                    if os.name == "posix":
                        info = folder.stat(); self.assertIn((info.st_dev,info.st_ino), durable)
                    self.assertFalse((folder/"acquisition-outcome.json").exists())
                    if stage == failure:raise TimeoutError("software channel outcome timeout")
                class Channel:
                    def shutdown_write(self):pass
                    def recv_exit_status(self):wait("exit"); return 0
                    def makefile(self, mode):
                        if mode != "rb":raise AssertionError("binary original receipt required")
                        return self.stdout
                class Input(io.StringIO):channel = Channel()
                class Output:
                    channel = Channel()
                    def readline(self, maximum):return raw
                    def read(self, maximum):wait("remainder"); return b""
                class Error:
                    def read(self, maximum):wait("stderr"); return b""
                class Connection:
                    def get_transport(self):return Transport()
                    def exec_command(self, command, timeout):
                        output = Output(); output.channel.stdout = output
                        return Input(), output, Error()
                with patch("os.fsync", side_effect=sync), patch("time.time", side_effect=[100.,103.,110.]), patch("time.perf_counter_ns", side_effect=[0,3_000_000_000,10_000_000_000]):
                    if failure:
                        with self.assertRaises(TimeoutError):
                            admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",Connection())], folder)
                    else:
                        acquired = admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",Connection())], folder)
                        self.assertEqual(acquired, (raw,(folder/"receipt.json").read_bytes()))
                expected = ["remainder", "stderr", "exit"]
                self.assertEqual(waits, expected[:expected.index(failure)+1] if failure else expected)
                self.assertEqual((folder/"capture.json").read_bytes(), raw)
                if failure:
                    self.assertFalse((folder/"acquisition-outcome.json").exists())
                else:
                    outcome = json.loads((folder/"acquisition-outcome.json").read_bytes())
                    self.assertEqual(outcome["outcome_reference_received_epoch"], 110.)

    def test_receipt_fsync_failure_stops_before_later_channel_reads(self):
        import os
        key_bytes = b"synthetic-receipt-fsync-failure-key"
        pin = "SHA256:"+base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        enrolled = self.enrollment(transport={"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":pin}})
        folder = self.folder/"receipt-fsync-failure"; folder.mkdir(); waits = []
        class Key:
            def asbytes(self):return key_bytes
        class Transport:
            def is_active(self):return True
            def is_authenticated(self):return True
            def get_remote_server_key(self):return Key()
        class Channel:
            def shutdown_write(self):pass
            def recv_exit_status(self):waits.append("exit"); return 0
            def makefile(self, mode):
                if mode != "rb":raise AssertionError("binary original receipt required")
                return self.stdout
        class Input(io.StringIO):channel = Channel()
        class Output:
            channel = Channel()
            def readline(self, maximum):return b"original-partial-reply\n"
            def read(self, maximum):waits.append("remainder"); return b""
        class Error:
            def read(self, maximum):waits.append("stderr"); return b""
        class Connection:
            def get_transport(self):return Transport()
            def exec_command(self, command, timeout):
                output = Output(); output.channel.stdout = output
                return Input(), output, Error()
        real_sync = os.fsync
        def sync(descriptor):
            if (folder/"receipt.json").exists():
                target = (folder/"receipt.json").stat(); actual = os.fstat(descriptor)
                if (target.st_dev,target.st_ino) == (actual.st_dev,actual.st_ino):
                    raise OSError("software receipt durability failure")
            return real_sync(descriptor)
        with patch("os.fsync", side_effect=sync):
            with self.assertRaisesRegex(OSError, "receipt durability failure"):
                admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",Connection())], folder)
        self.assertEqual(waits, [])
        self.assertEqual((folder/"capture.json").read_bytes(), b"original-partial-reply\n")
        self.assertFalse((folder/"acquisition-outcome.json").exists())

    def test_text_default_SSH_output_is_reopened_binary_without_decoding_raw(self):
        key_bytes = b"synthetic-text-default-route-key"
        pin = "SHA256:"+base64.b64encode(hashlib.sha256(key_bytes).digest()).decode().rstrip("=")
        enrolled = self.enrollment(transport={"route":["INTERNAL"], "host_key_fingerprints":{"INTERNAL":pin}})
        folder = self.folder/"binary-original-source"; folder.mkdir()
        raw = b"malformed-original-\xff-reply\n"; modes = []
        class Key:
            def asbytes(self):return key_bytes
        class Transport:
            def is_active(self):return True
            def is_authenticated(self):return True
            def get_remote_server_key(self):return Key()
        class Channel:
            def shutdown_write(self):pass
            def recv_exit_status(self):return 0
            def makefile(self, mode):
                modes.append(mode)
                if mode != "rb":raise AssertionError("binary mode required")
                output = io.BytesIO(raw); output.channel = self
                return output
        class Input(io.StringIO):channel = Channel()
        class TextOutput(io.StringIO):
            channel = Channel()
            def readline(self, maximum):raise AssertionError("default text reader must not decode source")
        class Connection:
            def get_transport(self):return Transport()
            def exec_command(self, command, timeout):return Input(), TextOutput(), io.BytesIO(b"")
        with self.assertRaises(UnicodeDecodeError):
            admission.collect_root_prefix_v3(enrolled, self.metadata, [("INTERNAL",Connection())], folder)
        self.assertEqual(modes, ["rb"])
        self.assertEqual((folder/"capture.json").read_bytes(), raw)
        receipt = json.loads((folder/"receipt.json").read_bytes())
        self.assertEqual(receipt["sha256"], admission.sha(raw))
        self.assertEqual(receipt["bytes"], len(raw))


if __name__ == "__main__":unittest.main()
