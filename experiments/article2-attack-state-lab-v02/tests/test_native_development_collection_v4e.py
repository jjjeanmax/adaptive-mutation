"""Genuine signed V3 software sources; no VM, real actors, labels or fit."""
from dataclasses import asdict,replace
import importlib.util
import json
from pathlib import Path
import sys
from threading import Event
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import native_development_collection_v4e as collection
from native_clock_channel_v4 import canonical,durable_write,sha

spec=importlib.util.spec_from_file_location('E_unchanged_signed_D_fixtures',LAB/'tests/test_native_development_collection_v4d.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
engine=fixture.comparison


class NativeCollectionV4eTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.NativeV4dAdapterTests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.NativeV4dAdapterTests.tearDownClass()

    def setUp(self):
        self.d=fixture.NativeV4dAdapterTests('runTest');self.d.setUp();self.addCleanup(self.d.doCleanups)
        self.f=self.d.f;self.policy=collection.NativeCollectionPolicyV4e()
        self.raw=canonical(asdict(self.policy))+b'\n';self.clock_samples=[]
        self.config=collection.NativeCollectionConfigV4e(**asdict(self.d.config))
        self.bootstrap_delay=2.;self.READY_save_delay=0.;self.fail_close=None
        def client_clock(query):
            now=self.f.timer.perf()
            value={'accepted':True,'reference_before_epoch':now,'reference_after_epoch':now,'qpc_duration_ns':0,
                'qemu_binding':{'software_USERS_PID':990},'native':{'query_id':query,'native_epoch':now,
                'native_monotonic_ns':self.f.timer.wall(),'boot_id':'software-USERS-boot'}}
            self.clock_samples.append(value);return value
        self.f.controller.clock_sample=client_clock
        original=self.f.controller.release
        def released(ready):
            self.assertTrue(ready['legacy_last_scheduled_capture_epoch_is_conservative_lower_bound'])
            self.assertEqual(ready['last_scheduled_capture_epoch'],ready['advertised_final_capture_lower_bound_epoch'])
            return original(ready)
        self.f.controller.release=released

    def collect(self):
        original=engine._verify_open_prefix;original_json=collection._json
        def qualification(*args):
            result=original(*args)
            # Deliberately outside ALL actual clock-query brackets, so this
            # tests startup critical-path time rather than clock uncertainty.
            self.f.timer.sleep(self.bootstrap_delay)
            return result
        def save(path,value):
            original_json(path,value)
            if path.name=='READY-lower-bound.json':self.f.timer.sleep(self.READY_save_delay)
        worker=self.d.worker_class()
        self.d.fail_close=self.fail_close
        with patch.object(collection,'_providers',return_value=engine),patch.object(engine,'_validate_connections'),\
            patch.object(engine,'actual_baseline',self.f.baseline),patch.object(engine,'_verify_open_prefix',qualification),\
            patch.object(collection,'_json',save),patch.object(collection.previous.transport,'PersistentNativeRootV4c',worker):
            return collection.collect_native_development_v4e(self.f.source,expected_source_sha256=sha(self.f.source_raw),
                connections=self.f.connections,config=self.config,policy_raw=self.raw,expected_policy_sha256=sha(self.raw),
                output_directory=self.f.root/'E',client_controller=self.f.controller,wall_ns=self.f.timer.wall,
                perf_ns=self.f.timer.wall,perf_counter=self.f.timer.perf,sleep=self.f.timer.sleep)

    def verify(self,result):
        with patch.object(collection,'_providers',return_value=engine):
            return collection.verify_native_development_collection_v4e(result.directory,
                expected_artifact_inventory_sha256=result.artifact_inventory_sha256,
                expected_admission_inventory_sha256=result.admission_inventory_sha256,
                expected_native_profile_sha256=result.native_profile_sha256,
                expected_transport_profile_sha256=result.transport_profile_sha256,expected_policy_sha256=sha(self.raw))

    def test_closed_policy_keeps_source_caps_and_separates_14_from_other_cleanup_budgets(self):
        p=collection.NativeCollectionPolicyV4e.from_bytes(self.raw,sha(self.raw))
        self.assertEqual((p.bootstrap_queries_per_asset,p.active_poll_count,p.total_queries_per_asset,p.clock_capsules_per_asset),(1,11,12,13))
        self.assertEqual((p.source_epoch_max_seconds,p.worker_external_timeout_seconds,p.client_parent_physical_seconds),(60,90,57))
        self.assertEqual(p.maximum_origin_to_active_anchor_seconds+40+p.reserved_final_poll_and_clock_seconds+p.minimum_source_tail_margin_seconds,60)
        for key,value in(('active_poll_count',12),('maximum_start_jitter_seconds',.3),('source_epoch_max_seconds',61)):
            with self.subTest(key=key),self.assertRaises(ValueError):replace(p,**{key:value}).validate()

    def test_genuine_factory_accepts_real_bootstrap_then_11_active_originals_after_worker_exits(self):
        result=self.collect()
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
        self.assertEqual(self.f.calls,{'DMZ':12,'INTERNAL':12})
        batch=self.verify(result)
        self.assertIs(type(batch),fixture.fixture.evidence.VerifiedNativeV3Series)
        self.assertFalse(batch.authorized_record()['pending'])
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertTrue(outcome['artifact_inventory_final_for_full_admission'])
        self.assertFalse(outcome['inventory_is_HOLD_time_snapshot'])
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(account['clock_capsules'],{'DMZ':13,'INTERNAL':13})
        self.assertEqual(sum(v['phase']=='bootstrap'for v in account['attempts']),2)
        schedule=json.loads((result.directory/'active-schedule.json').read_bytes())
        ready=json.loads((result.directory/'READY-lower-bound.json').read_bytes())
        self.assertNotIn('last_scheduled_capture_epoch',ready)
        self.assertLessEqual(ready['advertised_final_capture_lower_bound_epoch'],schedule['actual_last_scheduled_capture_epoch'])
        self.assertTrue(all(w.closed and not w.failed for w in self.d.workers.values()))

    def test_measured_3372ms_plus_READY_687ms_bootstrap_no_longer_consumes_active_slot(self):
        # The old engine starts its4s schedule BEFORE bootstrap/qualification.
        # Reproduce its deterministic failure with the observed critical-path
        # components, injected after both bootstrap clock queries finish.
        original=engine._verify_open_prefix;delay=3.372+.329+.687
        def slow_qualification(*args):
            value=original(*args);self.f.timer.sleep(delay);return value
        with patch.object(engine,'_verify_open_prefix',slow_qualification):old=self.d.collect()
        self.assertEqual(old.status,'HOLD')
        inner=json.loads((old.directory/'comparison-engine/result.json').read_bytes())
        self.assertEqual(inner['failure']['reason'],'fixed_native_cadence_overrun_no_catchup')
        self.assertEqual(self.f.calls,{'DMZ':1,'INTERNAL':1})
        # A fresh software source epoch, not a replacement of that old attempt.
        self.d.doCleanups();self.d=fixture.NativeV4dAdapterTests('runTest');self.d.setUp();self.addCleanup(self.d.doCleanups)
        self.f=self.d.f;self.config=collection.NativeCollectionConfigV4e(**asdict(self.d.config))
        samples=[]
        def sample(query):
            now=self.f.timer.perf();v={'accepted':True,'reference_before_epoch':now,'reference_after_epoch':now,'qpc_duration_ns':0,
                'qemu_binding':{'software_USERS_PID':990},'native':{'native_epoch':now,'native_monotonic_ns':self.f.timer.wall(),
                'boot_id':'software-USERS-boot','query_id':query}};samples.append(v);return v
        self.f.controller.clock_sample=sample
        self.bootstrap_delay=delay
        result=self.collect()
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
        self.assertIs(type(self.verify(result)),fixture.fixture.evidence.VerifiedNativeV3Series)
        self.assertEqual(self.f.controller.released,1)

    def test_slow_durable_READY_is_before_anchor_not_silently_inside_first_active_slot(self):
        self.READY_save_delay=3.
        result=self.collect()
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
        self.verify(result)
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        first=[v for v in account['attempts']if v['phase']=='active'and v['active_index']==0]
        self.assertTrue(all(0<=v['active_dispatch_jitter_seconds']<=.25 for v in first))

    def test_origin_to_anchor_over14_refuses_START_and_active_queries_and_retains_bootstrap(self):
        self.bootstrap_delay=14.
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':1,'INTERNAL':1});self.assertEqual(self.f.controller.released,0)
        self.assertTrue((result.directory/'series/acquisition-series.json').exists())
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(1,1))
        with self.assertRaisesRegex(ValueError,'incomplete_E'):self.verify(result)

    def test_active_overrun_never_catches_up_or_returns_a_full_series(self):
        original=engine.ActualClockChannel.capsule;DMZ_first_active_clock_complete=Event()
        def late_return(channel):
            value=original(channel)
            if len(channel.capsules)==3:
                if channel.asset=='DMZ':DMZ_first_active_clock_complete.set()
                else:
                    self.assertTrue(DMZ_first_active_clock_complete.wait(5))
                    self.f.timer.sleep(4.4)
            return value
        with patch.object(engine.ActualClockChannel,'capsule',late_return):result=self.collect()
        self.assertEqual(result.status,'HOLD');self.assertEqual(self.f.calls,{'DMZ':2,'INTERNAL':2})
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(outcome['failure']['reason'],'E_fixed_active_cadence_overrun_no_catchup')
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(sum(v['status']=='not_attempted_after_HOLD'for v in account['attempts']),20)
        with self.assertRaisesRegex(ValueError,'incomplete_E'):self.verify(result)

    def test_worker_exit_failure_retains_all_queries_but_never_full_admits(self):
        self.fail_close='INTERNAL'
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':12,'INTERNAL':12})
        with self.assertRaisesRegex(ValueError,'incomplete_E'):self.verify(result)

    def test_first_active_dispatch_late_refuses_START_without_reanchoring(self):
        original_pool=collection.ThreadPoolExecutor;owner=self
        class LatePool(original_pool):
            delayed=False
            def submit(self,fn,*args,**kwargs):
                if fn.__name__=='poll'and args[1]==1 and not self.delayed:
                    self.delayed=True;owner.f.timer.sleep(.3)
                future=super().submit(fn,*args,**kwargs)
                # This case isolates a late-but-COMPLETED dispatch. Pending
                # owned queries deliberately have a separate unresolved-exit
                # HOLD and must not be mistaken for this completed case.
                if fn.__name__=='poll'and args[1]==1:future.result(timeout=5)
                return future
        with patch.object(collection,'ThreadPoolExecutor',LatePool):result=self.collect()
        self.assertEqual(result.status,'HOLD');self.assertEqual(self.f.controller.released,0)
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(outcome['failure']['reason'],'E_first_active_dispatch_budget_exceeded_NO_START')
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(1,1))

    def test_START_exception_never_sends_parallel_ABORT_or_claims_owned_exit(self):
        def uncertain(_):raise OSError('constructed_START_transport_acceptance_unknown')
        self.f.controller.release=uncertain
        result=self.collect();self.assertEqual(result.status,'HOLD')
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertFalse(outcome['actual_owned_client_exit_verified'])
        self.assertFalse(outcome['artifact_inventory_final_for_full_admission'])
        self.assertTrue(outcome['inventory_is_HOLD_time_snapshot'])
        self.assertEqual((self.f.controller.aborted,self.f.controller.finished),(0,0))
        self.assertTrue((result.directory/'client-owned-cleanup-HOLD.json').exists())

    def test_last_active_poll_tail_cannot_consume_reserved_source_margin(self):
        original=engine.ActualClockChannel.capsule;DMZ_final=Event()
        def late_final(channel):
            value=original(channel)
            if len(channel.capsules)==13:
                if channel.asset=='DMZ':DMZ_final.set()
                else:
                    self.assertTrue(DMZ_final.wait(5));self.f.timer.sleep(3.6)
            return value
        with patch.object(engine.ActualClockChannel,'capsule',late_final):result=self.collect()
        self.assertEqual(result.status,'HOLD');self.assertEqual(self.f.calls,{'DMZ':12,'INTERNAL':12})
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(outcome['failure']['reason'],'E_actual_final_poll_or_clock_consumed_reserved_source_margin')
        with self.assertRaisesRegex(ValueError,'incomplete_E'):self.verify(result)

    def test_original_four_sample_client_clock_still_rejects_over60_seconds(self):
        samples=[]
        for now in(1.,1.01,62.,62.01):
            samples.append({'accepted':True,'reference_before_epoch':now,'reference_after_epoch':now,'qpc_duration_ns':0,
                'qemu_binding':{'software_PID':990},'native':{'native_epoch':now,'native_monotonic_ns':round(now*1e9),
                'boot_id':'software-USERS-boot'}})
        with self.assertRaisesRegex(ValueError,'60s_exceeded'):collection._client_clock_support(samples,'software-root-clock')

    def test_extra_file_or_changed_original_receipt_is_rejected(self):
        result=self.collect()
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
        (result.directory/'poll-000-DMZ/receipt.json').write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError,'artifacts_changed'):self.verify(result)


if __name__=='__main__':unittest.main()
