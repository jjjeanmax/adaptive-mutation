"""Actual V2 row/session software fixtures; no traffic or accuracy assertions."""
from __future__ import annotations
import base64
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
import unittest

LAB=Path(__file__).resolve().parents[1];sys.path.insert(0,str(LAB))
import continuous_native_r08b as shared
import incremental_http_r08b as source
from enterprise_inputs_r08 import admit_inputs
from r07_features import vectorize_records

spec=importlib.util.spec_from_file_location("incremental_http_real_api_fixture",LAB/"deployment/corporate-services-v2/tests/test_api_v2.py")
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
CLOCK="incremental-http-fixture-reference"


def encoded(value):return source.v2.canonical(value)+b"\n"


class IncrementalHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.V2Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.V2Tests.tearDownClass()
    def setUp(self):
        self.api=fixture.V2Tests(methodName="runTest");self.api.setUp()
        self.enrolled=source.enrollment(CLOCK,{"route":["192.168.125.20","10.10.40.5"],
            "host_key_fingerprints":{"192.168.125.20":"SHA256:"+"a"*43,"10.10.40.5":"SHA256:"+"b"*43},"agent_forwarding":False})
        self.identity={"pid":self.api.meta["pid"],"startticks":100,"boot_id":self.api.meta["boot_id"],"uid":999,
            "invocation_id":"a"*32,"journal_device":1,"journal_inode":50,"journal_uid":999,"journal_gid":987,"journal_mode":0o600}

    def recorder(self,root):return source.Recorder(root,self.enrolled,self.api.meta["case_id"],self.api.meta["producer_id"])
    def reply(self,recorder,*,data=None,change=None):
        raw=b"".join(encoded(row)for row in self.api.journal.rows);offset=recorder.query["offset"]
        chunk=raw[offset:]if data is None else data
        value={"schema_version":1,"kind":"root_readonly_api_complete_line_chunk_r08b","metadata":self.api.meta,
            "binding":copy.deepcopy(self.identity),"registry_file_sha256":source.v2.sha(self.api.registry_raw),"public_key_sha256":self.api.pin,
            "source_read_before_epoch_ns":101_000_000_000,"source_read_after_epoch_ns":101_001_000_000,
            "offset_before":offset,"offset_after":offset+len(chunk),"size_before":len(raw),"size_after":len(raw),
            "retained_incomplete_tail_bytes":0,"more_bytes_at_observed_size":False,"raw_complete_lines_base64":base64.b64encode(chunk).decode()}
        if change:change(value)
        return encoded(value)
    def receipt(self,received):return {"reference_clock_id":CLOCK,"reference_before_epoch":received-.01,
        "reference_received_epoch":received,"collector_before_monotonic_ns":round((received-90-.01)*1e9),
        "collector_received_monotonic_ns":round((received-90)*1e9)}
    @staticmethod
    def descriptor(path):return{"path":str(path),"sha256":source.v2.sha(path.read_bytes())}

    def index(self,root,captured,*,clock_received=100.01):
        public=root/"public";public.mkdir();files={"registry.json":self.api.registry_raw,"issuer.pub":self.api.public}
        custody={name:{"path":"/etc/lab02-api-v2/"+name,"uid":0,"gid":987,"mode":0o640,"device":1,"inode":number+70,
            "bytes":len(raw),"sha256":source.v2.sha(raw)}for number,(name,raw)in enumerate(files.items())}
        header={"schema_version":1,"kind":"root_api_publication_snapshot_r08b","asset_id":"DMZ.API","boot_id":self.api.meta["boot_id"],
            "files_sha256":{name:source.v2.sha(raw)for name,raw in files.items()},"protected_custody_before":custody,"protected_custody_after":copy.deepcopy(custody)}
        files["publication.json"]=encoded(header)
        for name,raw in files.items():(public/name).write_bytes(raw)
        receipt={"schema_version":1,"kind":"first_complete_api_publication_acquisition_r08b","reference_clock_id":CLOCK,
            "asset_id":"DMZ.API","boot_id":self.api.meta["boot_id"],"files":{name:{"sha256":source.v2.sha(raw),"bytes":len(raw),
                "reference_before_epoch":98.99,"reference_received_epoch":99.,"qpc_duration_ns":10_000_000}for name,raw in files.items()}}
        (public/"receipt.json").write_bytes(encoded(receipt))
        clock={"schema_version":1,"asset_id":"INTERNAL","boot_id":self.api.meta["boot_id"],"method":"reference-bracketed-native-clock",
            "samples":[{"reference_before_epoch":raw-1.001,"native_epoch":raw,"reference_after_epoch":raw-.999}for raw in(99.,101.)],
            "valid_raw_start_epoch":99.,"valid_raw_end_epoch":101.}
        (public/"clock.json").write_bytes(encoded(clock))
        receipt={"schema_version":1,"kind":"independent_measured_clock_acquisition_r08b","reference_clock_id":CLOCK,"asset_id":"INTERNAL",
            "boot_id":self.api.meta["boot_id"],"clock_sha256":source.v2.sha(encoded(clock)),"reference_before_epoch":clock_received-.009,
            "reference_received_epoch":clock_received,"qpc_duration_ns":9_000_000}
        (public/"clock-receipt.json").write_bytes(encoded(receipt))
        profile={"native_authorization_contract":{"schema_version":1,"mode":fixture.c.authz.DUAL_USE_MODE,
            "issuer_id":self.api.meta["issuer_id"],"public_key_sha256":self.api.pin},"require_verified_entity":True,
            "continuous_native_admission_r08b":{"schema_version":1,"protocol_sha256":shared.PROTOCOL_SHA256,"reference_clock_id":CLOCK},
            "enterprise_context_enrollment_r08":{"schema_version":1,"service_classes":{"DMZ.API":"public_api"},
                "interaction_classes":{"http_request":"api","auth_attempt":"identity"},"principal_roles":[{"principal_id":"qa_a",
                    "role":"administrator","valid_from_epoch":90.,"valid_until_epoch":1000.}]}}
        profile_path=root/"profile.json";profile_path.write_bytes(encoded(profile))
        index={"schema_version":1,"kind":source.INDEX_KIND,"protocol_sha256":shared.PROTOCOL_SHA256,"run_start_epoch":90.,"window_seconds":2.,
            "profile":self.descriptor(profile_path),"stream":{"manifest":{"path":captured["path"],"sha256":captured["sha256"]},"payload_artifacts":captured["payload_artifacts"]},
            "publication":self.descriptor(public/"publication.json"),"publication_receipt":self.descriptor(public/"receipt.json"),
            "clocks":[{"clock":self.descriptor(public/"clock.json"),"receipt":self.descriptor(public/"clock-receipt.json")}]}
        path=root/"index.json";path.write_bytes(encoded(index));return path

    def prepare(self,root,captured,**kwargs):
        path=self.index(root,captured,**kwargs);result=shared.prepare_incremental_http(path,source.v2.sha(path.read_bytes()),root/"prepared")
        entry={"prepared_manifest":str(root/"prepared/manifest.json"),"prepared_manifest_sha256":result["manifest_sha256"],
            "payload_artifacts":result["payload_artifacts"],"windows_sha256":result["windows_sha256"]}
        return shared.load_authorized_observations(entry),result

    def test_real_login_and_failed_other_account_keep_same_observable_source_session(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/"raw");anonymous=self.api.request();login=self.api.login(cookie=anonymous['cookie']);recorder.record(self.reply(recorder),self.receipt(102.))
            self.api.request('/api/login',method='POST',body={'username':'other_account','password':'fixture-wrong'},cookie=login['cookie'])
            recorder.record(self.reply(recorder),self.receipt(103.));captured=recorder.close()
            values,result=self.prepare(root,captured);rows,profile,native,manifest,authorization=values
            batch=admit_inputs(rows,profile,authorization,native);vectors=vectorize_records(batch.normalized_records())
            self.assertIsNone(native);self.assertEqual(result['events'],5);self.assertEqual(manifest['kind'],source.KIND)
            self.assertTrue(any(event['source']=='auth'and event['result']=='failure'for row in batch.records for event in row['events']))
            self.assertTrue(any(features['auth_failures']>0 for _,features in vectors))
            entities=authorization.provenance['public_entity_bindings'];authenticated=[v for v in entities.values()if v['quality_tier']!='anonymous_session']
            initial=[v for v in entities.values()if v['quality_tier']=='anonymous_session']
            self.assertEqual(len({v['public_entity_id']for v in authenticated}),1);self.assertTrue(all(v['principal_id']=='qa_a'for v in authenticated))
            self.assertEqual(len(initial),1);self.assertIsNone(initial[0]['principal_id']);self.assertNotEqual(initial[0]['server_session_id'],authenticated[0]['server_session_id'])
            self.assertEqual(sorted({v['raw_first_receipt_epoch']for v in authorization.provenance['events'].values()}),[102.,103.])

    def test_more_than_128_polls_store_append_bytes_once_without_api_restart(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');login=self.api.login()
            recorder.record(self.reply(recorder),self.receipt(102.))
            for number in range(129):recorder.record(self.reply(recorder),self.receipt(103.+number))
            self.api.request('/api/items',cookie=login['cookie']);recorder.record(self.reply(recorder),self.receipt(233.))
            captured=recorder.close();observed,meta,_,frames,_=source.admit_stream(root/'raw',captured['sha256'])
            self.assertEqual(len(frames),131);self.assertEqual(len(observed),2);self.assertEqual(meta['pid'],self.api.meta['pid'])
            self.assertEqual(sum(len(base64.b64decode(frame['raw_complete_lines_base64']))for frame in frames),sum(len(encoded(row))for row in self.api.journal.rows))
            values,_=self.prepare(root,captured);self.assertEqual(sum(len(row['events'])for row in values[0]),3)

    def test_inode_restart_and_truncation_refusals_preserve_raw_reply_and_receipt(self):
        for failure in('inode','pid','truncate'):
            with self.subTest(failure=failure),tempfile.TemporaryDirectory()as directory:
                root=Path(directory);recorder=self.recorder(root/'raw');self.api.setUp();self.identity['boot_id']=self.api.meta['boot_id']
                recorder.query=source.request(self.api.meta['case_id'],self.api.meta['producer_id']);self.api.login()
                recorder.record(self.reply(recorder),self.receipt(102.))
                def mutate(value):
                    if failure=='inode':value['binding']['journal_inode']+=1
                    elif failure=='pid':value['binding']['startticks']+=1
                    else:value['size_before']-=1;value['size_after']-=1
                bad=self.reply(recorder,change=mutate)
                with self.assertRaises(ValueError):recorder.record(bad,self.receipt(103.))
                self.assertEqual((root/'raw/chunk-00001.json').read_bytes(),bad)
                self.assertEqual(len((root/'raw/receipts.jsonl').read_bytes().splitlines()),2)
                captured=recorder.close();self.assertIsNotNone(captured['failure'])
                with self.assertRaises(ValueError):source.admit_stream(root/'raw',captured['sha256'])

    def test_incomplete_or_oversized_returned_row_is_not_a_complete_source_chunk(self):
        with tempfile.TemporaryDirectory()as directory:
            recorder=self.recorder(Path(directory)/'raw');self.api.login()
            with self.assertRaises(ValueError):recorder.record(self.reply(recorder,data=encoded(self.api.journal.rows[0])[:-1]),self.receipt(102.))
            self.assertIsNotNone(recorder.close()['failure'])

    def test_clock_late_proof_waits_without_replacing_original_raw_first_receipt(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');self.api.login();recorder.record(self.reply(recorder),self.receipt(102.))
            values,_=self.prepare(root,recorder.close(),clock_received=105.)
            proof=values[4].provenance['events'];self.assertTrue(all(v['raw_first_receipt_epoch']==102. and v['proof_complete_first_receipt_epoch']==105. for v in proof.values()))
            self.assertTrue(all(event['received_s']==15. for row in values[0]for event in row['events']))

    def test_reordered_actual_rows_and_tampered_derived_receipt_are_refused(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');login=self.api.login();self.api.request(cookie=login['cookie'])
            bad=b''.join(encoded(row)for row in reversed(self.api.journal.rows));recorder.record(self.reply(recorder,data=bad),self.receipt(102.))
            with self.assertRaises(ValueError):self.prepare(root,recorder.close())
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');self.api.setUp();self.identity['boot_id']=self.api.meta['boot_id']
            recorder.query=source.request(self.api.meta['case_id'],self.api.meta['producer_id']);self.api.login();recorder.record(self.reply(recorder),self.receipt(102.))
            self.prepare(root,recorder.close());out=root/'prepared';header=json.loads((out/'manifest.json').read_bytes())
            rows=[json.loads(line)for line in(out/'windows.jsonl').read_bytes().splitlines()]
            for row in rows:
                for event in row['events']:event['received_s']+=1
            (out/'windows.jsonl').write_bytes(b''.join(encoded(row)for row in rows));header['files_sha256']['windows.jsonl']=source.v2.sha((out/'windows.jsonl').read_bytes())
            (out/'manifest.json').write_bytes(encoded(header))
            with self.assertRaisesRegex(ValueError,'independent source replay'):
                source.load_prepared(out,source.v2.sha((out/'manifest.json').read_bytes()))

    def test_empty_prefix_never_provides_q0_and_clock_jump_is_durably_refused(self):
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');recorder.record(self.reply(recorder),self.receipt(102.))
            captured=recorder.close()
            with self.assertRaisesRegex(ValueError,'empty prefix cannot establish q0'):source.admit_stream(root/'raw',captured['sha256'])
        with tempfile.TemporaryDirectory()as directory:
            root=Path(directory);recorder=self.recorder(root/'raw');self.api.login();recorder.record(self.reply(recorder),self.receipt(102.))
            receipt=self.receipt(103.);receipt['reference_received_epoch']+=1
            with self.assertRaises(ValueError):recorder.record(self.reply(recorder),receipt)
            self.assertTrue((root/'raw/chunk-00001.json').exists());recorder.close()



if __name__=='__main__':unittest.main()
