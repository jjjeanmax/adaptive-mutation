"""Small signed SOFTWARE equality/falsification tests. No G, VM or network.

Raw OS reports are artificial boundaries from the original V3 fixture factories.
New batches must match every original source/proof field; only admission kind,
stream ID and implementation identity differ by the explicit new authority.
"""
import copy
import hashlib
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/corporate-services-v4'))
import incremental_source_admission_v4 as new

def load(name,path):
    spec=importlib.util.spec_from_file_location(name,path)
    m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m);return m

api=load('incremental_original_API_signed_fixtures',LAB/'tests/test_api_capture_admission_v3.py')
native=load('incremental_original_native_signed_fixtures',LAB/'tests/test_native_v3_proof.py')

def api_inventory(files,pairs):
    values={k:api.admission.sha(v)for k,v in files.items()}
    for i,(raw,receipt)in enumerate(pairs):
        names=('clock.json','clock-receipt.json')if i==0 else('clock-extra-%04d.json'%i,'clock-receipt-extra-%04d.json'%i)
        values.update({k:api.admission.sha(v)for k,v in zip(names,(raw,receipt))})
    return api.admission.sha(api.admission.canonical(values))

def native_inventory(files,pairs):
    values={k:native.c.sha(v)for k,v in files.items()}
    for asset,items in pairs.items():
        for i,pair in enumerate(items):
            values.update({k:native.c.sha(v)for k,v in zip((f'clock-{asset}-{i:03}.json',f'clock-receipt-{asset}-{i:03}.json'),pair)})
    return native.c.sha(native.c.canonical(values))

def normalized_admission(value):
    result=copy.deepcopy(value)
    for field in('kind','admission_stream_id','provider_module_sha256'):result.pop(field)
    return result


class APIIncrementalSessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):api.APICaptureAdmissionV3Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):api.APICaptureAdmissionV3Tests.tearDownClass()
    def setUp(self):
        self.f=api.APICaptureAdmissionV3Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
    def inputs(self):
        first=self.f.fixture.request();enrolled=self.f.enrollment();args=[self.f.arguments(received=103.)]
        self.f.fixture.request('/api/login',method='POST',body={'username':'qa_a','password':'wrong'},cookie=first['cookie'])
        args.append(self.f.arguments(received=104.))
        self.f.fixture.login(cookie=first['cookie']);args.append(self.f.arguments(received=105.))
        return enrolled,args,[self.f.series(enrolled,args[:i])for i in(1,2,3)]
    def compare(self,cache_bytes):
        enrollment,args,prefixes=self.inputs();session=new.APIReplayAdmissionSession(enrollment,cache_bytes=cache_bytes)
        reference=api.admission.APIAsOfAdmissionV3(enrollment)
        for i,files in enumerate(prefixes):
            pairs=[(args[0][1],args[0][3])];pin=api_inventory(files,pairs);when=106.+i
            expected=api.admission.verify_api_capture_series_v3(files,*pairs[0],enrollment,expected_input_inventory_sha256=pin)
            result=session.callback(files,pairs,expected_input_inventory_sha256=pin,admitted_at_epoch=when)
            self.assertEqual(result.authorized_record()['status'],'verified',result.authorized_record())
            self.assertIs(type(result.prefix()),new.IncrementalVerifiedAPIPrefixV4)
            self.assertIsNot(type(result.prefix()),api.admission.VerifiedAPIBatchV3)
            self.assertEqual(api.admission.canonical(expected.authorized_record()),api.admission.canonical(result.prefix().authorized_record()))
            left=[normalized_admission(v.authorized_record())for v in reference.ingest(expected,admitted_at_epoch=when)]
            right=[normalized_admission(v.authorized_record())for v in result.admissions()]
            self.assertEqual(left,right)
        return session
    def test_all_source_proof_fields_and_admissions_equal_reference_with_reused_snapshots(self):
        session=self.compare(new.MAX_CACHE_BYTES)
        self.assertGreaterEqual(session.statistics()['hits'],3)
        self.assertEqual(session.statistics()['misses'],3)
        self.assertEqual(len(session.callbacks()),3)
        self.assertTrue(all(type(v)is dict for v in session.callbacks()))
    def test_cache_disabled_and_actual_LRU_eviction_keep_identical_source_results(self):
        self.compare(0)
        # A new fixture because the API source is append-only even in software.
        self.f.doCleanups();self.f=api.APICaptureAdmissionV3Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        enrollment,args,prefixes=self.inputs();pairs=[(args[0][1],args[0][3])]
        second=self.f.series_batch(prefixes[1],args[0],enrollment).authorized_record()
        session=new.APIReplayAdmissionSession(enrollment,cache_bytes=len(api.admission.canonical(second))+512)
        for i,files in enumerate(prefixes):
            result=session.callback(files,pairs,expected_input_inventory_sha256=api_inventory(files,pairs),admitted_at_epoch=106.+i)
            self.assertEqual(result.authorized_record()['status'],'verified')
            expected=self.f.series_batch(files,args[0],enrollment)
            self.assertEqual(expected.authorized_record(),result.prefix().authorized_record())
        self.assertGreater(session.statistics()['evictions'],0)
        self.assertLessEqual(session.statistics()['retained_payload_bytes'],session.statistics()['maximum_payload_bytes'])
    def test_missing_clock_revisited_and_all_included_future_receipts_refused(self):
        self.f.fixture.request();e=self.f.enrollment();arg=self.f.arguments();files=self.f.series(e,[arg])
        s=new.APIReplayAdmissionSession(e)
        pending=s.callback(files,[],expected_input_inventory_sha256='0'*64,admitted_at_epoch=103.5)
        self.assertEqual(pending.authorized_record()['status'],'pending');self.assertIsNone(pending.prefix())
        pairs=[(arg[1],arg[3])]
        ready=s.callback(files,pairs,expected_input_inventory_sha256=api_inventory(files,pairs),admitted_at_epoch=106.)
        self.assertEqual(ready.authorized_record()['status'],'verified')
        self.assertEqual(ready.admissions()[0].authorized_record()['raw_receipt_epoch'],103.)
        early=new.APIReplayAdmissionSession(e).callback(files,pairs,expected_input_inventory_sha256=api_inventory(files,pairs),admitted_at_epoch=105.9)
        self.assertEqual(early.authorized_record()['status'],'refused');self.assertEqual(early.admissions(),())
    def test_mutated_capture_receipt_clock_and_order_cannot_hit_a_valid_cache(self):
        self.f.fixture.request();e=self.f.enrollment();args=[self.f.arguments(received=103.),self.f.arguments(received=104.)]
        base=self.f.series(e,args);pairs=[(args[0][1],args[0][3])]
        for kind in('capture','receipt','clock','order'):
            with self.subTest(kind=kind):
                s=new.APIReplayAdmissionSession(e)
                good=s.callback(base,pairs,expected_input_inventory_sha256=api_inventory(base,pairs),admitted_at_epoch=106.)
                self.assertEqual(good.authorized_record()['status'],'verified')
                changed=dict(base);cpairs=list(pairs)
                if kind=='clock':
                    value=json.loads(pairs[0][0]);value['boot_id']='not-the-enrolled-boot';raw=api.admission.canonical(value)
                    receipt=json.loads(pairs[0][1]);receipt.update(sha256=api.admission.sha(raw),bytes=len(raw))
                    cpairs=[(raw,api.admission.canonical(receipt))]
                elif kind=='order':
                    manifest=json.loads(changed['acquisition-series.json']);manifest['entries'].reverse()
                    changed['acquisition-series.json']=api.admission.canonical(manifest)+b'\n'
                else:
                    name='capture-00001.json'if kind=='capture'else'receipt-00001.json'
                    changed[name]+=b' '
                pin=api_inventory(changed,cpairs)
                with self.assertRaises(ValueError):
                    api.admission.verify_api_capture_series_v3(changed,*cpairs[0],e,expected_input_inventory_sha256=pin)
                bad=s.callback(changed,cpairs,expected_input_inventory_sha256=pin,admitted_at_epoch=107.)
                self.assertEqual(bad.authorized_record()['status'],'refused');self.assertEqual(bad.admissions(),())
                with self.assertRaisesRegex(ValueError,'halted'):s.callback(base,pairs,expected_input_inventory_sha256=api_inventory(base,pairs),admitted_at_epoch=108.)
    def test_pending_callback_advances_session_watermark_before_later_completion(self):
        self.f.fixture.request();e=self.f.enrollment();arg=self.f.arguments();files=self.f.series(e,[arg])
        s=new.APIReplayAdmissionSession(e)
        pending=s.callback(files,[],expected_input_inventory_sha256='0'*64,admitted_at_epoch=107.)
        self.assertEqual(pending.authorized_record()['status'],'pending')
        pairs=[(arg[1],arg[3])]
        backward=s.callback(files,pairs,expected_input_inventory_sha256=api_inventory(files,pairs),admitted_at_epoch=106.)
        self.assertEqual(backward.authorized_record()['status'],'refused')
        self.assertEqual(backward.authorized_record()['error']['reason'],'incremental_callback_reference_clock_regression')
        self.assertIsNone(backward.prefix());self.assertEqual(backward.admissions(),())
    def test_code_pin_change_and_caller_fake_validator_or_JSON_never_mint(self):
        self.f.fixture.request();e=self.f.enrollment();arg=self.f.arguments();files=self.f.series(e,[arg]);pairs=[(arg[1],arg[3])]
        pin=api_inventory(files,pairs);s=new.APIReplayAdmissionSession(e)
        self.assertEqual(s.callback(files,pairs,expected_input_inventory_sha256=pin,admitted_at_epoch=106.).authorized_record()['status'],'verified')
        original=Path.read_bytes;target=Path(api.admission.__file__).resolve()
        def changed(path):
            raw=original(path);return raw+b'\n# mutated validation source'if path.resolve()==target else raw
        with patch.object(Path,'read_bytes',changed):
            bad=s.callback(files,pairs,expected_input_inventory_sha256=pin,admitted_at_epoch=107.)
            self.assertEqual(bad.authorized_record()['status'],'refused');self.assertIsNone(bad.prefix())
        with self.assertRaises(ValueError):new.IncrementalVerifiedAPIPrefixV4({})
        with self.assertRaisesRegex(ValueError,'provider_owned_API_cache'):
            new._verify_api_series(files,*pairs[0],e,expected_input_inventory_sha256=pin,_cache=object())
        with self.assertRaisesRegex(ValueError,'live_requires'):new.APIReplayAdmissionSession(e,mode='live')


class NativeIncrementalSessionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):native.NativeV3ProofTests.setUpClass()
    @classmethod
    def tearDownClass(cls):native.NativeV3ProofTests.tearDownClass()
    def setUp(self):
        self.f=native.NativeV3ProofTests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
    def compare(self,series,pairs,times,cache_bytes=new.MAX_CACHE_BYTES):
        e=self.f.enrollment();s=new.NativeReplayAdmissionSession(e,cache_bytes=cache_bytes)
        ref=native.evidence.NativeV3AsOfAdmission(e);outputs=[]
        for files,when in zip(series,times):
            expected=self.f.batch(files,pairs);pin=native_inventory(files,pairs)
            result=s.callback(files,pairs,expected_input_inventory_sha256=pin,admitted_at_epoch=when)
            self.assertEqual(result.authorized_record()['status'],'verified',result.authorized_record())
            self.assertEqual(native.c.canonical(expected.authorized_record()),native.c.canonical(result.prefix().authorized_record()))
            left=[normalized_admission(v.authorized_record())for v in ref.ingest(expected,admitted_at_epoch=when)]
            right=[normalized_admission(v.authorized_record())for v in result.admissions()]
            self.assertEqual(left,right);outputs.append(result)
        return s,outputs
    def test_late_parent_lineage_is_new_context_with_exact_prior_child_proofs(self):
        T=native.T;child=self.f.snapshot('INTERNAL');parent=self.f.snapshot('DMZ');pairs=self.f.clocks(T+2.6)
        series=[self.f.series([('INTERNAL',child,T+2.1)]),self.f.series([('INTERNAL',child,T+2.1),('DMZ',parent,T+4)])]
        s,outputs=self.compare(series,pairs,[T+2.7,T+4.1])
        self.assertGreater(s.statistics()['hits'],0)
        self.assertEqual(sum(v.authorized_record()['record_type']=='lineage_update'for v in outputs[1].admissions()),1)
        first=outputs[0].admissions()[0].authorized_record()
        self.assertEqual(first['proof_complete_epoch'],T+2.6)
        self.assertEqual(first,outputs[0].admissions()[0].authorized_record())
    def test_later_required_audit_records_revisit_pending_without_retiming_raw_first(self):
        T=native.T;pairs=self.f.clocks();partial=self.f.audits['INTERNAL'].rsplit(b'type=SYSCALL',1)[0]
        child=self.f.snapshot('INTERNAL',audit=partial);parent=self.f.snapshot('DMZ')
        old=[('INTERNAL',child,T+2.1),('DMZ',parent,T+2.2)]
        series=[self.f.series(old),self.f.series(old+[('INTERNAL',self.f.snapshot('INTERNAL'),T+2.4)])]
        s,out=self.compare(series,pairs,[T+3.1,T+3.2])
        self.assertTrue(out[0].prefix().authorized_record()['pending'])
        collections=[v.authorized_record()for v in out[1].admissions()if(v.authorized_record()['payload']['native_fact']or{}).get('operation')=='collection_action']
        self.assertEqual(len(collections),1);self.assertEqual(collections[0]['raw_receipt_epoch'],T+2.1)
        self.assertEqual(collections[0]['proof_complete_epoch'],T+3)
        self.assertGreater(s.statistics()['hits'],0)
    def test_disabled_cache_and_input_bound_native_cache_seal(self):
        T=native.T;pairs=self.f.clocks();files=self.f.series()
        self.compare([files],pairs,[T+3.1],cache_bytes=0)
        e=self.f.enrollment();s=new.NativeReplayAdmissionSession(e)
        good=s.callback(files,pairs,expected_input_inventory_sha256=native_inventory(files,pairs),admitted_at_epoch=T+3.1)
        self.assertEqual(good.authorized_record()['status'],'verified')
        keys=list(s._cache._entries);self.assertEqual(len(keys),2)
        left,right=keys;s._cache._entries[left]=s._cache._entries[right]
        bad=s.callback(files,pairs,expected_input_inventory_sha256=native_inventory(files,pairs),admitted_at_epoch=T+3.2)
        self.assertEqual(bad.authorized_record()['status'],'refused');self.assertEqual(bad.admissions(),())
        self.assertIn('input_binding_changed',bad.authorized_record()['error']['reason'])


if __name__=='__main__':unittest.main()
