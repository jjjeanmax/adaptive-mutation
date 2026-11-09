"""SOFTWARE K fixture: original signed proof/real FIFO, no VM/source actions."""
from dataclasses import asdict, replace
import ast
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
O=LAB/'deployment/eve-ng-operator';T=LAB/'tests'
sys.path[:0]=[str(O),str(T)]
import native_development_collection_v4k as collection
import test_native_development_collection_v4j as Jtests
original=Jtests.original_tests


class KSoftwareHarness(unittest.TestCase):
    """Public SOFTWARE helper for K bridge tests; no inherited J test cases."""
    @classmethod
    def setUpClass(cls): Jtests.NativeCollectionV4jTests.setUpClass()
    @classmethod
    def tearDownClass(cls): Jtests.NativeCollectionV4jTests.tearDownClass()
    delay_handoff = Jtests.NativeCollectionV4jTests.delay_handoff

    def setUp(self):
        Jtests.NativeCollectionV4jTests.setUp(self)
        self.h.policy=collection.NativeCollectionPolicyV4k()
        self.h.raw=collection.canonical(asdict(self.h.policy))+b'\n'
        base_factory=self.h.d.worker_class
        self.negative_close=None
        owner=self
        def worker_class():
            base=base_factory()
            class SoftwareDWorker(base):
                def __init__(worker,connection,asset,boot,*args,**kwargs):
                    super().__init__(connection,asset,boot,*args,**kwargs)
                    worker.boot=boot
                    worker.worker['worker_source_sha256']=collection.DIAGNOSTIC_WORKER_SHA
                def close(worker):
                    if owner.negative_close is not None and owner.negative_close[0]==worker.asset:
                        code=owner.negative_close[1];worker.closed=True;worker.failed=True
                        value={'kind':'actual_persistent_root_SSH_worker_exit_v4d','worker':worker.worker,'queries':worker.sequence,
                            'actual_SSH_exit_verified':code>=0,'actual_SSH_exit_code':code if code>=0 else None,
                            'observed_SSH_exit_status':code,'stdout_suffix_bytes':0,'stderr_bytes':0,
                            'state':'closed_unsuccessful'if code>=0 else'ownership_unresolved',
                            'source_success_or_admission':False,'failed_control_or_query':True}
                        collection._json(worker.directory/'worker-failed-exit-observation.json',value)
                        if code>=0:collection._json(worker.directory/'worker-exit.json',value)
                        raise ValueError('closed_unsuccessful_native_worker_NO_source_admission')
                    return super().close()
            return SoftwareDWorker
        self.h.d.worker_class=worker_class

    def collect(self):
        path=Path(original.__file__);source=path.read_text()
        cls=next(n for n in ast.parse(source).body if isinstance(n,ast.ClassDef) and n.name=='NativeCollectionV4iTests')
        node=next(n for n in cls.body if isinstance(n,ast.FunctionDef) and n.name=='collect')
        text=ast.get_source_segment(source,node)
        text=collection.parent._changed(text,[
            ("patch.object(collection.previous.transport,'PersistentNativeRootV4c',worker)",
             "patch.object(collection.diagnostic,'PersistentNativeRootV4d',worker)",1),
            ('collection.collect_native_development_v4i(', 'collection.collect_native_development_v4k(',1)])
        scope=dict(original.__dict__,collection=collection)
        exec(compile(text,'<K_same_signed_SOFTWARE_FIFO_harness_explicit_D_worker>','exec'),scope)
        return scope['collect'](self.h)

    def verify(self,result):
        with patch.object(collection,'_providers',return_value=original.engine):
            return collection.verify_native_development_collection_v4k(result.directory,**self.h.pins(result))


class KTests(KSoftwareHarness):
    # Do not inherit/rerun the old J test methods under an implicit version.
    pass


def test_new_policy_and_isolation(self):
    old_module=collection.parent.previous.transport
    p=collection.NativeCollectionPolicyV4k.from_bytes(self.h.raw,collection.sha(self.h.raw))
    self.assertEqual(p.transport_module_sha256,collection.DIAGNOSTIC_TRANSPORT_SHA)
    self.assertEqual(p.diagnostic_worker_sha256,collection.DIAGNOSTIC_WORKER_SHA)
    self.assertEqual((p.source_epoch_max_seconds,p.client_wall_seconds,p.worker_external_timeout_seconds),(60,25,90))
    self.assertEqual((p.retention_queue_capacity_pairs,p.total_queries_per_asset,p.active_period_seconds),(1,22,2.))
    self.assertIs(collection.parent.previous.transport,old_module)
    self.assertNotEqual(old_module.WORKER_SHA256,collection.DIAGNOSTIC_WORKER_SHA)
    for key,value in [('source_epoch_max_seconds',61),('maximum_start_jitter_seconds',.3),('max_total_events',10001)]:
        with self.assertRaises(ValueError):replace(p,**{key:value}).validate()
    old=(O/'native-development-collection-policy-v4j.json').read_bytes()
    with self.assertRaises(ValueError):collection.NativeCollectionPolicyV4k.from_bytes(old,collection.sha(old))


def test_genuine_K_positive_and_old_profile_rejection(self):
    result=self.collect()
    self.assertEqual(result.status,collection.COMPLETE,(result.directory/'result.json').read_text())
    batch=self.verify(result)
    self.assertIs(type(batch),original.fixture.fixture.evidence.VerifiedNativeV3Series)
    transport=json.loads((result.directory/'transport-profile.json').read_bytes())
    self.assertEqual(transport['kind'],collection.PROFILE_KIND)
    self.assertEqual(transport['worker_source_sha256'],collection.DIAGNOSTIC_WORKER_SHA)
    with patch.object(collection.parent,'_providers',return_value=original.engine),self.assertRaises(ValueError):
        collection.parent.verify_native_development_collection_v4j(result.directory,**self.h.pins(result))
    self.assertFalse(json.loads((result.directory/'result.json').read_bytes())['formal_capture_authorized'])


def test_genuine_K_skip_keeps_original_clock_and_positive_proofs(self):
    self.delay_handoff(9,2.374)
    result=self.collect()
    self.assertEqual(result.status,collection.COMPLETE,(result.directory/'result.json').read_text())
    self.verify(result)
    a=json.loads((result.directory/'attempt-accounting.json').read_bytes())
    self.assertEqual(a['actual_query_count_per_asset'],21)
    self.assertEqual([r['planned_slot_index']for r in a['opportunities']if r['status']=='skipped_expired_opportunity'],[9])
    self.assertTrue((result.directory/'poll-009-INTERNAL/capture.json').exists())
    self.assertEqual(a['clock_capsules'],{'DMZ':22,'INTERNAL':22})


def test_terminal_missing_remains_PARTIAL(self):
    self.delay_handoff(20,2.374)
    result=self.collect();self.assertEqual(result.status,collection.PARTIAL,(result.directory/'result.json').read_text())
    with self.assertRaises(ValueError):self.verify(result)


def test_negative_close_is_custody_only_and_unknown_rejected(self):
    with tempfile.TemporaryDirectory()as tmp:
        worker=object.__new__(collection.diagnostic.PersistentNativeRootV4d)
        worker.directory=Path(tmp);worker.closed=True;worker.failed=True;worker.asset='DMZ';worker.boot='fixture-boot';worker.sequence=2
        worker.worker={'worker_source_sha256':collection.DIAGNOSTIC_WORKER_SHA,'asset_id':'DMZ','boot_id':'fixture-boot'}
        value={'kind':'actual_persistent_root_SSH_worker_exit_v4d','worker':worker.worker,'queries':2,
            'actual_SSH_exit_verified':True,'actual_SSH_exit_code':21,'observed_SSH_exit_status':21,
            'stdout_suffix_bytes':0,'stderr_bytes':4,'state':'closed_unsuccessful','source_success_or_admission':False,
            'failed_control_or_query':True}
        def save(v):
            for name in ('worker-exit.json','worker-failed-exit-observation.json'):
                (worker.directory/name).write_bytes(collection.canonical(v)+b'\n')
        save(value);self.assertTrue(collection._closed_unsuccessful_worker(worker))
        for change in ({'actual_SSH_exit_code':-1},{'actual_SSH_exit_verified':False},{'source_success_or_admission':True},
                       {'observed_SSH_exit_status':0},{'queries':3},{'worker':dict(worker.worker,boot_id='foreign')}):
            save(dict(value,**change));self.assertFalse(collection._closed_unsuccessful_worker(worker))
        save(value)
        (worker.directory/'worker-exit.json').write_bytes(b'{}')
        self.assertFalse(collection._closed_unsuccessful_worker(worker))


def test_actual_collector_closed21_keeps_source_HOLD_but_not_unknown_custody(self):
    self.h.f.fail_poll=('INTERNAL',2);self.negative_close=('INTERNAL',21)
    result=self.collect();self.assertEqual(result.status,'HOLD')
    outcome=json.loads((result.directory/'result.json').read_bytes())
    self.assertNotEqual(outcome['failure']['reason'],'I_actual_worker_exit_unresolved')
    self.assertTrue((result.directory/'worker-INTERNAL-negative-closure.json').exists())
    with self.assertRaises(ValueError):self.verify(result)


def test_actual_collector_EOF_minus1_stays_ownership_unknown(self):
    self.h.f.fail_poll=('INTERNAL',2);self.negative_close=('INTERNAL',-1)
    result=self.collect();self.assertEqual(result.status,'HOLD')
    outcome=json.loads((result.directory/'result.json').read_bytes())
    self.assertEqual(outcome['failure']['reason'],'I_actual_worker_exit_unresolved')
    self.assertFalse((result.directory/'worker-INTERNAL-negative-closure.json').exists())
    with self.assertRaises(ValueError):self.verify(result)


for _function in (test_new_policy_and_isolation,test_genuine_K_positive_and_old_profile_rejection,
        test_genuine_K_skip_keeps_original_clock_and_positive_proofs,test_terminal_missing_remains_PARTIAL,
        test_negative_close_is_custody_only_and_unknown_rejected,
        test_actual_collector_closed21_keeps_source_HOLD_but_not_unknown_custody,
        test_actual_collector_EOF_minus1_stays_ownership_unknown):
    setattr(KTests,_function.__name__,_function)

if __name__=='__main__':
    unittest.main(defaultTest='KTests')
