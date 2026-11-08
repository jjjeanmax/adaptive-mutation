"""Prospective native G: signed software sources, original V3 factories, no VM."""
from dataclasses import asdict,replace
import importlib.util
import json
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import native_development_collection_v4g as collection
import native_single_copy_series_v4g as layout
from native_clock_channel_v4 import canonical,durable_write,sha
spec=importlib.util.spec_from_file_location('G_unchanged_signed_D_fixtures',LAB/'tests/test_native_development_collection_v4d.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
engine=fixture.comparison

class NativeCollectionV4gTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.NativeV4dAdapterTests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.NativeV4dAdapterTests.tearDownClass()
    def setUp(self):
        self.d=fixture.NativeV4dAdapterTests('runTest');self.d.setUp();self.addCleanup(self.d.doCleanups)
        self.f=self.d.f;self.policy=collection.NativeCollectionPolicyV4g()
        self.raw=canonical(asdict(self.policy))+b'\n'
        self.config=collection.NativeCollectionConfigV4g(**asdict(self.d.config))
        self.bootstrap_delay=2.;self.append_delay_query=None;self.fail_close=None
        def client_clock(query):
            now=self.f.timer.perf()
            return {'accepted':True,'reference_before_epoch':now,'reference_after_epoch':now,'qpc_duration_ns':0,
                'qemu_binding':{'software_USERS_PID':990},'native':{'query_id':query,'native_epoch':now,
                'native_monotonic_ns':self.f.timer.wall(),'boot_id':'software-USERS-boot'}}
        self.f.controller.clock_sample=client_clock
    def collect(self):
        original_verify=layout.verify_open_prefix;original_append=layout.SingleCopyNativeSeriesV4g.append
        def qualify(*args):
            value=original_verify(*args);self.f.timer.sleep(self.bootstrap_delay);return value
        def append(series,asset,*args,**kwargs):
            value=original_append(series,asset,*args,**kwargs)
            query=sum(e['asset_id']==asset for e in series.entries)-1
            if asset=='INTERNAL'and query==self.append_delay_query:self.f.timer.sleep(self.append_delay)
            return value
        self.d.fail_close=self.fail_close
        with patch.object(collection,'_providers',return_value=engine),patch.object(engine,'_validate_connections'),\
                patch.object(engine,'actual_baseline',self.f.baseline),patch.object(layout,'verify_open_prefix',qualify),\
                patch.object(layout.SingleCopyNativeSeriesV4g,'append',append),\
                patch.object(collection.previous.transport,'PersistentNativeRootV4c',self.d.worker_class()):
            return collection.collect_native_development_v4g(self.f.source,expected_source_sha256=sha(self.f.source_raw),
                connections=self.f.connections,config=self.config,policy_raw=self.raw,expected_policy_sha256=sha(self.raw),
                output_directory=self.f.root/'G',client_controller=self.f.controller,wall_ns=self.f.timer.wall,
                perf_ns=self.f.timer.wall,perf_counter=self.f.timer.perf,sleep=self.f.timer.sleep)
    def pins(self,result):
        return dict(expected_artifact_inventory_sha256=result.artifact_inventory_sha256,
            expected_admission_inventory_sha256=result.admission_inventory_sha256,
            expected_native_profile_sha256=result.native_profile_sha256,
            expected_transport_profile_sha256=result.transport_profile_sha256,expected_policy_sha256=sha(self.raw))
    def verify(self,result):
        with patch.object(collection,'_providers',return_value=engine):
            return collection.verify_native_development_collection_v4g(result.directory,**self.pins(result))
    def assert_complete(self,result):
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())
    def test_closed_2s_policy_fits_original_source_worker_clock_and_client_caps(self):
        p=collection.NativeCollectionPolicyV4g.from_bytes(self.raw,sha(self.raw))
        self.assertEqual((p.total_queries_per_asset,p.clock_capsules_per_asset,p.active_period_seconds),(22,23,2.))
        self.assertEqual((p.source_epoch_max_seconds,p.worker_external_timeout_seconds,p.client_parent_physical_seconds),(60,90,57))
        self.assertEqual(p.maximum_origin_to_active_anchor_seconds+20*2+p.reserved_final_poll_and_clock_seconds+p.minimum_source_tail_margin_seconds,60)
        for key,value in [('active_period_seconds',1.),('maximum_start_jitter_seconds',.3),('max_series_bytes',256*1024*1024)]:
            with self.subTest(key=key),self.assertRaises(ValueError):replace(p,**{key:value}).validate()
    def test_full_genuine_factory_and_single_physical_original_layout(self):
        result=self.collect();self.assert_complete(result);batch=self.verify(result)
        self.assertIs(type(batch),fixture.fixture.evidence.VerifiedNativeV3Series)
        self.assertFalse(batch.authorized_record()['pending'])
        self.assertEqual(self.f.calls,{'DMZ':22,'INTERNAL':22})
        self.assertEqual(len(list(result.directory.glob('poll-*/capture.json'))),44)
        self.assertFalse(list((result.directory/'series').glob('capture-*.json')))
        self.assertFalse(list((result.directory/'series').glob('receipt-*.json')))
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(account['clock_capsules'],{'DMZ':23,'INTERNAL':23})
        self.assertEqual(len(list(result.directory.glob('pair-*-retention.json'))),22)
        self.assertTrue(all(v['full_pair_finished_reference_epoch']>=v['finished_reference_epoch']for v in account['attempts']))
        self.assertEqual(self.f.controller.released,1)
    def test_metadata_durability_is_inside_2s_critical_path_no_catchup(self):
        self.append_delay_query=1;self.append_delay=2.4
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':2,'INTERNAL':2})
        value=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(value['failure']['reason'],'G_fixed_active_cadence_overrun_no_catchup')
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(sum(v['status']=='not_attempted_after_HOLD'for v in account['attempts']),40)
        with self.assertRaisesRegex(ValueError,'incomplete_G'):self.verify(result)
    def test_final_metadata_durability_is_inside_original_tail_budget(self):
        self.append_delay_query=21;self.append_delay=3.6
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':22,'INTERNAL':22})
        value=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(value['failure']['reason'],'G_actual_final_poll_or_clock_consumed_reserved_source_margin')
        with self.assertRaisesRegex(ValueError,'incomplete_G'):self.verify(result)
    def test_bad_original_receipt_preserved_and_rejected(self):
        result=self.collect();self.assert_complete(result)
        path=result.directory/'poll-001-DMZ/receipt.json';path.write_bytes(b'{}\n')
        with self.assertRaisesRegex(ValueError,'artifacts_changed'):self.verify(result)
    def test_missing_actual_worker_exit_never_mints_full_capability(self):
        self.fail_close='DMZ';result=self.collect();self.assertEqual(result.status,'HOLD')
        with self.assertRaisesRegex(ValueError,'incomplete_G'):self.verify(result)
    def test_old_twelve_query_exit_receipt_rejected_even_if_clean(self):
        result=self.collect();self.assert_complete(result)
        path=result.directory/'worker-DMZ/worker-exit.json';value=json.loads(path.read_bytes());value['queries']=12
        path.write_bytes(canonical(value)+b'\n')
        with self.assertRaisesRegex(ValueError,'22_query'):collection._verified_worker_exits(result.directory,{a:w.worker for a,w in self.d.workers.items()})
    def test_original_genuine_prefixes_use_23_original_clock_pairs(self):
        import development_prefix_replay_v4g as prefix
        self.append_delay_query=1;self.append_delay=.2
        result=self.collect();self.assert_complete(result)
        with patch.object(collection,'_providers',return_value=engine):
            recipe=prefix.build_prefix_reservation(result.directory,family='native_delegated',verification_pins=self.pins(result))
        self.assertEqual(len(recipe.provenance['prefixes']),22)
        self.assertEqual(recipe.provenance['prefixes'][-1]['source_clock_pairs_by_asset'],{'DMZ':23,'INTERNAL':23})
        self.assertTrue(recipe.provenance['full_outer_verification_required_and_executed'])
        self.assertTrue(recipe.provenance['native_callbacks_include_actual_original_pair_metadata_fsync'])
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        pair=[a for a in account['attempts']if a['query_index']==1]
        first_receipt=max(a['finished_reference_epoch']for a in pair)
        durable=max(a['full_pair_finished_reference_epoch']for a in pair)
        self.assertGreater(durable,first_receipt+.19)
        self.assertEqual(recipe.provenance['prefixes'][1]['logical_callback_epoch'],durable)
        original=json.loads((result.directory/'admission-input-locations.json').read_bytes())
        self.assertEqual(recipe.blobs['original/capture-00001.json'],(result.directory/original['capture-00001.json']).read_bytes())
        # Run the ORIGINAL replay/factories, rather than treating saved JSON as a capability.
        logical=recipe.run()
        self.assertEqual(logical.authorized_record()['logical_result']['refusals'],[])

    def test_foreign_reused_and_wrong_query_original_paths_refused(self):
        # Filesystem metadata guards only: these bytes are NOT a source
        # capability and are never submitted to the genuine provider.
        root=self.f.root/'layout-negative';root.mkdir()
        folder=root/'poll-000-DMZ';folder.mkdir()
        cap,receipt=folder/'capture.json',folder/'receipt.json'
        durable_write(cap,b'filesystem-guard-fixture');durable_write(receipt,b'original-first-receipt-fixture')
        series=layout.SingleCopyNativeSeriesV4g(root/'series',{'software_filesystem_test_only':True})
        outside=self.f.root/'foreign.json';durable_write(outside,b'foreign')
        with self.assertRaisesRegex(ValueError,'path_escape'):layout.checked_read(root,outside,100)
        wrong=root/'poll-001-DMZ';wrong.mkdir()
        durable_write(wrong/'capture.json',cap.read_bytes());durable_write(wrong/'receipt.json',receipt.read_bytes())
        with self.assertRaisesRegex(ValueError,'exact_original_poll'):
            series.append('DMZ',cap.read_bytes(),receipt.read_bytes(),capture_path=wrong/'capture.json',receipt_path=wrong/'receipt.json')
        series.append('DMZ',cap.read_bytes(),receipt.read_bytes(),capture_path=cap,receipt_path=receipt)
        with self.assertRaisesRegex(ValueError,'reused'):
            series.append('DMZ',cap.read_bytes(),receipt.read_bytes(),capture_path=cap,receipt_path=receipt)

    def test_actual_reparse_root_or_input_refused(self):
        root=self.f.root/'reparse-negative';root.mkdir()
        target=root/'original.json';durable_write(target,b'original')
        alias=root/'alias.json';root_alias=self.f.root/'root-alias'
        try:os.symlink(target,alias);os.symlink(root,root_alias,target_is_directory=True)
        except OSError as error:self.skipTest('actual symlink creation unavailable: '+str(error.errno))
        with self.assertRaisesRegex(ValueError,'reparse_or_symlink'):layout.checked_read(root,alias,100)
        with self.assertRaisesRegex(ValueError,'root_or_parent_reparse'):layout.checked_directory(root_alias)

if __name__=='__main__':unittest.main()
