"""Signed software fixtures for continuous native admission, not live accuracy."""
from __future__ import annotations

import base64
import copy
import json
import importlib.util
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "deployment" / "continuous-monitor-r08"))
import cmr08_contract as monitor
import cmr08_producer as monitor_producer
import cmr08_collector as collector
import test_continuous_monitor_r08 as monitor_tests
import test_native_context_v2 as v2
from enterprise_inputs_r08 import admit_inputs
from r07_features import vectorize_records

import continuous_native_r08b as adapter

T = v2.T
CLOCK = "fixture-operator-reference"
MARKER = "lab02-monitor-pilot-marker-r08b.service"
SOURCE = ROOT / "deployment" / "continuous-monitor-r08"


def encoded(value):
    return monitor.canonical(value) + b"\n"


class ContinuousNativeR08bTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        v2.NativeAuthorizationV2Tests.setUpClass()
        cls.native = v2.NativeAuthorizationV2Tests(methodName="runTest")
        cls.temporary = tempfile.TemporaryDirectory(prefix="continuous-native-test-key-")
        cls.key_root = Path(cls.temporary.name)
        cls.private = cls.key_root / "monitor.key"
        cls.public = cls.key_root / "monitor.pub"
        cls.openssl = cls.native.openssl
        for args in (["genpkey", "-algorithm", "ED25519", "-out", str(cls.private)],
                     ["pkey", "-in", str(cls.private), "-pubout", "-out", str(cls.public)]):
            subprocess.run([cls.openssl, *args], check=True, capture_output=True, timeout=10)
        cls.public_sha = monitor.sha(cls.public.read_bytes())
        cls.signer = monitor.OpenSSLSourceKey(cls.openssl, cls.public, cls.public_sha,
                                             private_key=cls.private)

    @classmethod
    def tearDownClass(cls):
        cls.temporary.cleanup()
        v2.NativeAuthorizationV2Tests.tearDownClass()

    def profile(self):
        profile = self.native.profile()
        profile["enterprise_runtime_r08b"] = {"schema_version": 1, "reference_clock_id": CLOCK}
        profile["continuous_native_admission_r08b"] = {"schema_version":1,"protocol_sha256":adapter.PROTOCOL_SHA256,
                                                       "reference_clock_id":CLOCK}
        profile["enterprise_context_enrollment_r08"] = {
            "schema_version": 1, "service_classes": {"DMZ": "public_api", "INTERNAL": "internal_service"},
            "interaction_classes": {"inventory": "inventory", "read_fixture": "collection"},
            "principal_roles": [{"principal_id": principal, "role": role,
                "valid_from_epoch": T-10, "valid_until_epoch": T+100}
                for principal, role in (("qa_tr", "administrator"), ("dmz_svc_tr", "service"))]}
        return profile

    def publication(self, folder, files, clock, *, clock_domain=CLOCK):
        folder.mkdir()
        legacy = json.loads(files["capture.json"])
        asset, boot = legacy["asset_id"], legacy["boot_id"]
        old_enrollment = json.loads(files["native-enrollment.json"])
        transport = {key: value for key, value in old_enrollment.items() if key != "clock_ticks"}
        transport.update(schema_version=1, server_cert="/etc/lab02-native/server.crt",
            server_key="/etc/lab02-native/server.key", ca_cert="/etc/lab02-native/ca.crt",
            remote_client_cert="/etc/lab02-native/remote-client.crt" if asset == "DMZ" else None,
            remote_client_key="/etc/lab02-native/remote-client.key" if asset == "DMZ" else None)
        public_files = {"native-transport.json": encoded(transport),
            **{name: files[name] for name in ("signed-registry.json", "issuer.pub", "context-enrollment.json")}}
        paths = {"native-transport.json": str(v2.c.TRANSPORT), "signed-registry.json": str(v2.c.REGISTRY),
            "issuer.pub": str(v2.c.PUBLIC_KEY), "context-enrollment.json": str(v2.c.CONFIG)}
        custody = {name: {"path": paths[name], "uid": 0, "gid": 62020, "mode": 0o640,
            "device": 1, "inode": number+10, "bytes": len(raw), "sha256": monitor.sha(raw)}
            for number, (name, raw) in enumerate(public_files.items())}
        publication = {"schema_version": 1, "kind": "root_native_publication_snapshot_r08b",
            "asset_id": asset, "boot_id": boot, "kernel_clock_ticks": old_enrollment["clock_ticks"],
            "files_sha256": {name: monitor.sha(raw) for name, raw in public_files.items()},
            "protected_custody_before": custody, "protected_custody_after": copy.deepcopy(custody)}
        public_files["publication.json"] = encoded(publication)
        for name, raw in public_files.items():
            (folder / name).write_bytes(raw)
        receipt = {"schema_version": 1, "kind": "first_complete_native_publication_acquisition_r08b",
            "reference_clock_id": clock_domain, "asset_id": asset, "boot_id": boot,
            "files": {name: {"sha256": monitor.sha(raw), "bytes": len(raw),
                "reference_before_epoch": T+1.87, "reference_received_epoch": T+1.89,
                "qpc_duration_ns": 20_000_000} for name, raw in public_files.items()}}
        (folder / "publication-receipt.json").write_bytes(encoded(receipt))
        (folder / "clock.json").write_bytes(clock)
        clock_receipt = {"schema_version": 1, "kind": "independent_measured_clock_acquisition_r08b",
            "reference_clock_id": clock_domain, "asset_id": asset, "boot_id": boot,
            "clock_sha256": monitor.sha(clock), "reference_before_epoch": T+1.2,
            "reference_received_epoch": T+1.85, "qpc_duration_ns": 650_000_000}
        (folder / "clock-receipt.json").write_bytes(encoded(clock_receipt))
        return {"publication": self.descriptor(folder / "publication.json"),
            "publication_receipt": self.descriptor(folder / "publication-receipt.json"),
            "clocks": [{"clock": self.descriptor(folder / "clock.json"),
                        "receipt": self.descriptor(folder / "clock-receipt.json")} ]}

    @staticmethod
    def descriptor(path):
        return {"path": str(path), "sha256": monitor.sha(path.read_bytes())}

    def monitor_capture(self, folder, files, *, receipts=None, delayed_audit=False,
                        management=False, wrong_uid=False, wrong_audit=False, terminal_clock_fault=False):
        native = json.loads(files["capture.json"])
        asset, boot = native["asset_id"], native["boot_id"]
        enrollment = {"schema_version": 2, "kind": monitor.ENROLLMENT_KIND,
            "source_id": "fixture-native-"+asset, "asset_id": asset,
            "public_key_sha256": self.public_sha,
            "monitor_code_sha256": {name: monitor.sha((SOURCE/name).read_bytes()) for name in monitor.SOURCE_MODULES},
            "journal_units": [v2.c.UNIT, MARKER], "audit_rules_sha256": "b"*64,
            "audit_config_sha256": "c"*64, "monitor_protocol_sha256": monitor.AMENDMENT_SHA256,
            "audit_custody": {"kind": "ubuntu_audit_dirfd_writer_v1",
                "var_log": {"path": "/var/log", "uid": 0, "gid": 102, "mode": 0o775, "group_name": "syslog"},
                "trusted_syslog_members": [{"name": "syslog", "uid": 102, "primary_gid": 102}],
                "attacked_uids": [62020], "identity_files_sha256": {name: "f"*64 for name in
                    ("/etc/group", "/etc/passwd", "/etc/nsswitch.conf")}}}
        raw_enrollment = encoded(enrollment)
        identity = {"boot_id": boot, "machine_id_sha256": "d"*64, "pid": 1000,
            "startticks": 10, "uid": 0, "unit": monitor.UNIT, "invocation_id": "2"*32,
            "code_sha256": enrollment["monitor_code_sha256"]}
        builder = monitor_producer.FrameBuilder(raw_enrollment, identity, self.signer)
        rows = [json.loads(line) for line in files["journal.jsonl"].splitlines()]
        if management:
            rows = [{"__CURSOR": "management-cursor", "__REALTIME_TIMESTAMP": str(int((T+.01)*1e6)),
                "_BOOT_ID": boot, "_PID": "2000", "_UID": "0", "_SYSTEMD_UNIT": MARKER,
                "SYSLOG_IDENTIFIER": "lab02-monitor-management-validation", "MESSAGE": "MANAGEMENT ONLY"}]
        if wrong_uid:
            rows[0]["_UID"] = "62021"
        audit = b"" if management else files["audit.log"]
        if wrong_audit:
            audit = audit.replace(b"uid=62020", b"uid=62021")
        journal_rows = []
        for row in rows:
            fields = [key.encode()+b"="+value.encode() for key, value in row.items() if not key.startswith("__")]
            monotonic_us = (int((1000+.011)*1e6) if management else
                json.loads(row["MESSAGE"])["native"]["monotonic_ns"] // 1000 + 1000)
            journal_rows.append({"cursor": row["__CURSOR"], "realtime_us": int(row["__REALTIME_TIMESTAMP"]),
                "monotonic_us": monotonic_us, "boot_id": boot,
                "fields_base64": [base64.b64encode(value).decode() for value in fields]})
        chunks = [b"", audit] if delayed_audit else [audit]
        wires = []
        cursor, offset = "initial-known-cursor", 1000
        for number, part in enumerate(chunks):
            delivered = journal_rows if number == 0 else []
            after_cursor = delivered[-1]["cursor"] if delivered else cursor
            journal = {"cursor_before": cursor, "cursor_after": after_cursor, "records": delivered,
                "caught_up": True, "faults": []}
            position = {"device": 1, "inode": 3, "offset": offset}
            next_position = {**position, "offset": offset+len(part)}
            audited = {"position_before": position, "position_after": next_position,
                "spans": [{**position, "end_offset": offset+len(part), "raw_base64": base64.b64encode(part).decode()}] if part else [],
                "at_observed_eof": True, "rotation_observed": False, "faults": []}
            health = {"status": {"enabled": "1", "pid": "100", "lost": "0", "backlog": "0"},
                "daemon": {"pid": 100, "startticks": 20, "exe": "/usr/sbin/auditd"},
                "rules_sha256": "b"*64, "config_sha256": "c"*64, "faults": []}
            start = T-.1 if number == 0 else T+.10
            end = T+.09 if delayed_audit and number == 0 else T+.2
            capture = {"start_epoch_ns": int(start*1e9), "end_epoch_ns": int(end*1e9),
                "start_monotonic_ns": int((1000+start-T)*1e9), "end_monotonic_ns": int((1000+end-T)*1e9)}
            wires.append(builder.emit(journal, audited, health, copy.deepcopy(health), capture))
            cursor, offset = after_cursor, next_position["offset"]
        receipts = receipts or [T+(2 if asset == "DMZ" else 2.2)+number for number in range(len(wires))]
        samples = []
        for received in receipts:
            for delta in (-.001, 0, .0001):
                epoch = received+delta
                samples.append({"epoch_ns": int(epoch*1e9), "monotonic_ns": int((100+epoch-T)*1e9)})
        for delta in (.001, .002):
            epoch = receipts[-1]+delta
            samples.append({"epoch_ns": int(epoch*1e9), "monotonic_ns": int((100+epoch-T)*1e9)})
        if terminal_clock_fault:samples[-1]["epoch_ns"]+=1_000_000_000
        with mock.patch.object(collector, "clock_sample", side_effect=samples):
            report = collector.collect_stream(monitor_tests.ChunkTransport(wires), folder,
                enrollment_raw=raw_enrollment, enrollment_sha256=monitor.sha(raw_enrollment), verifier=self.signer)
        self.assertIsNone(report["failure"])
        return {"path": str(folder/"capture.json"), "sha256": report["manifest_sha256"],
            "enrollment_sha256": monitor.sha(raw_enrollment), "public_key_sha256": self.public_sha,
            "collector_source_sha256": monitor.sha(Path(collector.__file__).read_bytes())}

    def index(self, root, *, assets=("DMZ",), operations=None, clock_domain=CLOCK, **monitor_options):
        registry = self.native.signed(approved=False)
        descriptors = []
        for asset in assets:
            files, clock, _ = (self.native.select_fixture(asset, registry, operations) if operations is not None
                               else self.native.fixture(asset, registry))
            values = self.publication(root/(asset.lower()+"-publication"), files, clock, clock_domain=clock_domain)
            per_asset = dict(monitor_options)
            if isinstance(per_asset.get("receipts"), dict):
                per_asset["receipts"] = per_asset["receipts"][asset]
            values["monitor"] = self.monitor_capture(root/(asset.lower()+"-monitor"), files, **per_asset)
            descriptors.append(values)
        profile_path = root/"profile.json";profile_path.write_bytes(encoded(self.profile()))
        index = {"schema_version": 1, "kind": "independently_pinned_continuous_native_inputs_r08b",
            "protocol_sha256": adapter.PROTOCOL_SHA256, "run_start_epoch": T, "window_seconds": 1.,
            "profile": self.descriptor(profile_path), "sources": descriptors}
        index_path = root/"input-index.json";index_path.write_bytes(encoded(index))
        return index_path

    def load(self, root, index):
        output = root/"prepared"
        result = adapter.prepare(index, monitor.sha(index.read_bytes()), output)
        values = adapter.load_prepared(output, result["manifest_sha256"],
            expected_inventory=result["payload_artifacts"], expected_windows_sha256=result["windows_sha256"])
        return values, result, output

    def test_signed_v2_kernel_context_roundtrip_reaches_protected_feature_input(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            values, result, _ = self.load(root, self.index(root, assets=("DMZ", "INTERNAL")))
            rows, profile, native, manifest, authorization = values
            batch = admit_inputs(rows, profile, authorization, native)
            operations = {fact["operation"] for fact in native.facts}
            self.assertTrue({"execution_context", "discovery_action", "remote_connection",
                "remote_authentication", "remote_session_open", "collection_action"} <= operations)
            features = vectorize_records(batch.normalized_records())
            self.assertGreater(sum(f["endpoint_discovery_action_count"] for _, f in features), 0)
            self.assertGreater(sum(f["auth_remote_session_open_count"] for _, f in features), 0)
            self.assertGreater(sum(f["endpoint_collection_read_count"] for _, f in features), 0)
            self.assertEqual(manifest["kind"], "measured_continuous_native_authorization_r08b")
            self.assertFalse(manifest["ground_truth_used"])
            self.assertEqual(result["events"], len(native.facts))
            self.assertEqual(manifest["coverage_quality"], {"positive_observed_prefix": True, "whole_behavior": "unobserved",
                "healthy_idle_proved": False, "state_path_admitted": False, "stream_discontinuity": False})

    def test_management_only_raw_frame_never_supplies_normal_or_native_features(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);index = self.index(root, management=True)
            with self.assertRaisesRegex(ValueError, "no_native_observations"):
                self.load(root, index)
            self.assertFalse((root/"prepared").exists())

    def test_wrong_journal_uid_or_independent_kernel_uid_refuses_features(self):
        for bad in ("wrong_uid", "wrong_audit"):
            with self.subTest(bad=bad), tempfile.TemporaryDirectory() as directory:
                root = Path(directory);index = self.index(root, **{bad: True})
                with self.assertRaises(ValueError):
                    self.load(root, index)
                self.assertFalse((root/"prepared").exists())

    def test_later_audit_proof_does_not_backdate_first_complete_native_availability(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            values, _, _ = self.load(root, self.index(root, delayed_audit=True,
                operations={"authentication", "execution_context", "session_open", "discovery_action"},
                receipts=[T+2, T+3]))
            rows, profile, native, _, authorization = values
            admit_inputs(rows, profile, authorization, native)
            self.assertTrue(rows)
            self.assertTrue(all(abs(event["received_s"]-3.) < 1e-6 for row in rows for event in row["events"]))
            self.assertTrue(all(event["occurred_s"] < 2. for row in rows for event in row["events"]))

    def test_later_clock_acquisition_is_a_real_proof_dependency_not_zero_offset(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);index_path=self.index(root,
                operations={"authentication", "execution_context", "session_open", "discovery_action"})
            index=json.loads(index_path.read_bytes());descriptor=index["sources"][0]["clocks"][0]["receipt"]
            path=Path(descriptor["path"]);value=json.loads(path.read_bytes())
            value.update(reference_before_epoch=T+3.35,reference_received_epoch=T+4,qpc_duration_ns=650_000_000)
            path.write_bytes(encoded(value));descriptor["sha256"]=monitor.sha(path.read_bytes());index_path.write_bytes(encoded(index))
            values,_,_=self.load(root,index_path)
            self.assertTrue(all(abs(event["received_s"]-4.)<1e-6 for row in values[0] for event in row["events"]))
            provenance=values[4].provenance["events"]
            self.assertTrue(all(abs(item["raw_journal_first_frame_receipt_epoch"]-(T+2))<1e-6 for item in provenance.values()))

    def test_self_consistent_prepared_receipt_rewrite_cannot_bypass_raw_readmission(self):
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory)
            _,_,output=self.load(root,self.index(root,delayed_audit=True,
                operations={"authentication", "execution_context", "session_open", "discovery_action"},receipts=[T+2,T+3]))
            manifest_path=output/"manifest.json";manifest=json.loads(manifest_path.read_bytes())
            rows=[json.loads(line)for line in(output/"windows.jsonl").read_bytes().splitlines()]
            for row in rows:
                for event in row["events"]:event["received_s"]=2.
            (output/"windows.jsonl").write_bytes(b"".join(encoded(row)for row in rows))
            manifest["files_sha256"]["windows.jsonl"]=monitor.sha((output/"windows.jsonl").read_bytes())
            manifest_path.write_bytes(encoded(manifest))
            with self.assertRaisesRegex(ValueError,"independent source replay"):
                adapter.load_prepared(output,monitor.sha(manifest_path.read_bytes()))

    def test_common_ingress_keeps_actual_api_file_prefix_as_http(self):
        spec=importlib.util.spec_from_file_location('continuous_native_api_fixture',
            ROOT/'deployment/corporate-services-v2/tests/test_api_v2.py')
        fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
        fixture.V2Tests.setUpClass()
        try:
            case=fixture.V2Tests(methodName='runTest');case.setUp();login=case.login()
            case.request('/api/login',method='POST',body={'username':'attempted_other','password':'fixture-wrong'},cookie=login['cookie'])
            with tempfile.TemporaryDirectory()as directory:
                root=Path(directory);capture=case.capture_fixture(root/'http-source',receive=205.)
                index_path,_=case.preparation(root,[capture]);index=json.loads(index_path.read_bytes())
                profile_path=Path(index['profile']);profile=json.loads(profile_path.read_bytes())
                profile['enterprise_runtime_r08b']={'schema_version':1,'reference_clock_id':CLOCK}
                profile['continuous_native_admission_r08b']={'schema_version':1,'protocol_sha256':adapter.PROTOCOL_SHA256,
                                                           'reference_clock_id':CLOCK}
                profile['enterprise_context_enrollment_r08']={'schema_version':1,'service_classes':{'DMZ.API':'public_api'},
                    'interaction_classes':{'http_request':'api'},'principal_roles':[]}
                profile_path.write_bytes(encoded(profile));index['profile_sha256']=monitor.sha(profile_path.read_bytes())
                index_path.write_bytes(encoded(index));out=root/'http-prepared'
                result=fixture.prep.prepare(index_path,monitor.sha(index_path.read_bytes()),out)
                manifest=json.loads((out/'manifest.json').read_bytes())
                source_entry={'prepared_manifest':str(out/'manifest.json'),
                    'prepared_manifest_sha256':result['manifest_sha256'],'windows_sha256':result['windows_sha256'],
                    'payload_artifacts':manifest['files_sha256']}
                # The old capsule keeps its old semantics; r08b may not silently
                # reinterpret its pre-clock receipt as proof-complete arrival.
                with self.assertRaises(ValueError):adapter.load_authorized_observations(source_entry)
                wrapper_index=self.http_index(root,case,source_entry)
                wrapped=root/'http-r08b';new=adapter.prepare_http(wrapper_index,monitor.sha(wrapper_index.read_bytes()),wrapped)
                values=adapter.load_authorized_observations({'prepared_manifest':str(wrapped/'manifest.json'),
                    'prepared_manifest_sha256':new['manifest_sha256'],'windows_sha256':new['windows_sha256'],
                    'payload_artifacts':new['payload_artifacts']})
                batch=admit_inputs(values[0],values[1],values[4],values[2])
                self.assertIsNone(values[2]);self.assertTrue(batch.records)
                self.assertTrue(all(event['source']in{'http','auth'}for row in batch.records for event in row['events']))
                self.assertFalse(any(row.get('native_observations')for row in batch.records))
                proof=values[4].provenance['events']
                self.assertTrue(all(item['raw_first_receipt_epoch']==205. for item in proof.values()))
                self.assertTrue(all(abs(item['proof_complete_first_receipt_epoch']-208.002)<1e-6 for item in proof.values()))
                self.assertTrue(all(event['received_s']>118. for row in values[0]for event in row['events']))
                entities=values[4].provenance['public_entity_bindings']
                self.assertTrue(all(item['principal_id']=='qa_a'and item['quality_tier']=='verified_authenticated_session'
                    and item['physical_client_agent_proved']is False for item in entities.values()))
        finally:fixture.V2Tests.tearDownClass()

    def http_index(self,root,case,entry):
        public=root/'api-public';public.mkdir()
        files={'registry.json':case.registry_raw,'issuer.pub':case.public}
        custody={name:{'path':'/etc/lab02-api-v2/'+name,'uid':0,'gid':62021,'mode':0o640,
            'device':1,'inode':20+number,'bytes':len(raw),'sha256':monitor.sha(raw)}for number,(name,raw)in enumerate(files.items())}
        header={'schema_version':1,'kind':'root_api_publication_snapshot_r08b','asset_id':'DMZ.API','boot_id':case.meta['boot_id'],
            'files_sha256':{name:monitor.sha(raw)for name,raw in files.items()},'protected_custody_before':custody,
            'protected_custody_after':copy.deepcopy(custody)}
        files['publication.json']=encoded(header)
        for name,raw in files.items():(public/name).write_bytes(raw)
        receipt={'schema_version':1,'kind':'first_complete_api_publication_acquisition_r08b','reference_clock_id':CLOCK,
            'asset_id':'DMZ.API','boot_id':case.meta['boot_id'],'files':{name:{'sha256':monitor.sha(raw),'bytes':len(raw),
                'reference_before_epoch':98.99,'reference_received_epoch':99.,'qpc_duration_ns':10_000_000}for name,raw in files.items()}}
        (public/'receipt.json').write_bytes(encoded(receipt))
        clock={'schema_version':1,'asset_id':'INTERNAL','boot_id':case.meta['boot_id'],'method':'reference-bracketed-native-clock',
            'samples':[{'reference_before_epoch':raw-1.001,'native_epoch':raw,'reference_after_epoch':raw-.999}for raw in(99.,101.)],
            'valid_raw_start_epoch':99.,'valid_raw_end_epoch':101.}
        (public/'clock.json').write_bytes(encoded(clock))
        clock_receipt={'schema_version':1,'kind':'independent_measured_clock_acquisition_r08b','reference_clock_id':CLOCK,
            'asset_id':'INTERNAL','boot_id':case.meta['boot_id'],'clock_sha256':monitor.sha(encoded(clock)),
            'reference_before_epoch':100.001,'reference_received_epoch':100.01,'qpc_duration_ns':9_000_000}
        (public/'clock-receipt.json').write_bytes(encoded(clock_receipt))
        index={'schema_version':1,'kind':'independently_pinned_continuous_http_inputs_r08b','protocol_sha256':adapter.PROTOCOL_SHA256,
            'protected_api':{'manifest':{'path':entry['prepared_manifest'],'sha256':entry['prepared_manifest_sha256']},
                'payload_artifacts':entry['payload_artifacts'],'windows_sha256':entry['windows_sha256']},
            'publication':self.descriptor(public/'publication.json'),'publication_receipt':self.descriptor(public/'receipt.json'),
            'clocks':[{'clock':self.descriptor(public/'clock.json'),'receipt':self.descriptor(public/'clock-receipt.json')}]}
        path=root/'http-r08b-index.json';path.write_bytes(encoded(index));return path

    def test_clock_capsule_list_uses_earliest_actual_valid_proof_not_final_acquisition(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path=self.index(root,operations={'authentication','execution_context','session_open','discovery_action'})
            index=json.loads(path.read_bytes());first=index['sources'][0]['clocks'][0]
            old_pin=first['clock']['sha256'];clock=json.loads(Path(first['clock']['path']).read_bytes())
            for sample in clock['samples']:sample['reference_before_epoch']+=.0001;sample['reference_after_epoch']+=.0001
            later_clock=root/'later-clock.json';later_clock.write_bytes(encoded(clock))
            receipt=json.loads(Path(first['receipt']['path']).read_bytes());receipt.update(clock_sha256=monitor.sha(later_clock.read_bytes()),
                reference_before_epoch=T+8.99,reference_received_epoch=T+9,qpc_duration_ns=10_000_000)
            later_receipt=root/'later-clock-receipt.json';later_receipt.write_bytes(encoded(receipt))
            index['sources'][0]['clocks'].insert(0,{'clock':self.descriptor(later_clock),'receipt':self.descriptor(later_receipt)})
            path.write_bytes(encoded(index));values,_,_=self.load(root,path)
            self.assertTrue(all(abs(event['received_s']-2.)<1e-6 for row in values[0]for event in row['events']))
            self.assertTrue(all(item['source_clock_sha256']==old_pin for item in values[4].provenance['events'].values()))

    def test_native_public_entity_is_origin_session_not_shared_transport_or_case(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);values,_,_=self.load(root,self.index(root,assets=('DMZ','INTERNAL')))
            auth=values[4];native=values[2]
            dmz=next(f for f in native.facts if f['operation']=='remote_connection')
            target=next(f for f in native.facts if f['operation']=='remote_session_open')
            a=adapter.get_public_entity_binding(auth,dmz['event_id']);b=adapter.get_public_entity_binding(auth,target['event_id'])
            self.assertEqual(a['public_entity_id'],b['public_entity_id'])
            self.assertEqual(a['principal_id'],'qa_tr');self.assertEqual(b['target_scope_id'],'INTERNAL')
            self.assertNotEqual(a['server_process_ref'],b['server_process_ref'])
            target_proof=auth.provenance['events'][target['event_id']]
            self.assertNotEqual(target_proof['actual_transport_certificate_sha256'],b['actor_certificate_sha256'])
            self.assertFalse(b['physical_client_agent_proved']);self.assertFalse(b['cross_channel_join_proved'])

    def test_later_source_remote_proof_cannot_backfill_target_original_actor(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            values, _, _ = self.load(root, self.index(root, assets=("DMZ", "INTERNAL"),
                receipts={"DMZ": [T+3], "INTERNAL": [T+2]}))
            _, _, native, _, authorization = values
            target = next(f for f in native.facts if f["operation"] == "remote_session_open")
            assessment = authorization.assessments_by_event[target["event_id"]]
            self.assertFalse(assessment.available)
            self.assertIsNone(assessment.to_dict().get("principal_id"))
            public=adapter.get_public_entity_binding(authorization,target['event_id'])
            self.assertIsNone(public['public_entity_id']);self.assertEqual(public['quality_tier'],'unresolved_aggregate')

    def test_independently_acquired_clock_domain_must_match_protected_profile(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory);index = self.index(root, clock_domain="other-independent-clock")
            with self.assertRaises(ValueError):
                self.load(root, index)
            self.assertFalse((root/"prepared").exists())

    def test_outer_and_profile_protocol_pins_cannot_promote_an_older_method(self):
        for target in ('index','profile'):
            with self.subTest(target=target),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);path=self.index(root);index=json.loads(path.read_bytes())
                if target=='index':index['protocol_sha256']='eaf2f7501566ca99eafcd7d04b3fd0f4098d7680746b9a7ef913def49a0d6798'
                else:
                    profile_path=Path(index['profile']['path']);profile=json.loads(profile_path.read_bytes())
                    profile['continuous_native_admission_r08b']['protocol_sha256']='eaf2f7501566ca99eafcd7d04b3fd0f4098d7680746b9a7ef913def49a0d6798'
                    profile_path.write_bytes(encoded(profile));index['profile']=self.descriptor(profile_path)
                path.write_bytes(encoded(index))
                with self.assertRaises(ValueError):self.load(root,path)
                self.assertFalse((root/'prepared').exists())

    def test_terminal_clock_fault_after_last_good_frame_cannot_claim_clean_stream(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);path=self.index(root,terminal_clock_fault=True)
            with self.assertRaisesRegex(ValueError,'terminal/source clock discontinuity'):
                self.load(root,path)
            self.assertFalse((root/'prepared').exists())


if __name__ == "__main__":
    unittest.main()
