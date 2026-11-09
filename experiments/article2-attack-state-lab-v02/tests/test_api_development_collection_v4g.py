"""Signed SOFTWARE source fixtures; no VM/HTTP/data collection or accuracy."""
from concurrent.futures import Future
from dataclasses import asdict,replace
import importlib.util,json,sys,unittest
from pathlib import Path
from unittest.mock import patch
B=Path(__file__).resolve().parent
LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(B),str(LAB/'deployment/eve-ng-operator'),str(LAB/'deployment/corporate-services-v4'),str(LAB/'tests')]
import api_development_collection_v4g as G
import api_clock_channel_v4f as clocks
import test_api_development_collection_v4 as fixtures

class ImmediateExecutor:
    def __init__(self,**kwargs):pass
    def submit(self,fn):
        f=Future()
        try:f.set_result(fn())
        except BaseException as e:f.set_exception(e)
        return f
    def shutdown(self,**kwargs):pass

class APIGSoftwareTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixtures.APIDevelopmentCollectionV4Tests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixtures.APIDevelopmentCollectionV4Tests.tearDownClass()
    def setUp(self):
        self.f=fixtures.APIDevelopmentCollectionV4Tests('runTest');self.f.setUp();self.addCleanup(self.f.doCleanups)
        self.raw=G.canonical(asdict(G.CollectionPolicyV4g()))+b'\n'
        self.config=G.CollectionConfigV4g(**asdict(self.f.config),callback_operator_sha256='1'*64)
    def capture(self,*,slow_queries=(),seconds=.3,source_delay=None,wrong_boot=None,quiet_until_READY=False,callback=True):
        f=self.f
        class Wire(fixtures.ClockConnection,fixtures.Connection):
            def write(obj,text):
                super().write(text);q=json.loads(text).get('query_id')
                if wrong_boot is not None and q==wrong_boot:
                    value=json.loads(obj.output[-1]);value['boot_id']='wrong-boot';obj.output[-1]=G.canonical(value)+b'\n'
                if q in slow_queries:f.timer.sleep(seconds)
        self.wire=Wire(f.timer,f.source['boot_id'])
        class ExactClock(clocks.DeferringActualClockChannelV4f):
            def __init__(obj,*args,**kwargs):super().__init__(*args,**dict(kwargs,perf_ns=f.timer.wall))
        f.delay_capture_at=source_delay
        def source(*args):
            if quiet_until_READY and not f.ready:
                with patch.object(f.fixture.fixture,'request'):return f.capture(*args)
            return f.capture(*args)
        def ready(value):
            f.ready.append(value)
            path=f.root/'SOFTWARE-outer-control.json';raw=G.canonical({'kind':'SOFTWARE_not_actual_owner_exit'})+b'\n';path.write_bytes(raw)
            return {'schema_version':1,'kind':'API_G_source_first_horizon_control_outcome_v1',
                'operator_sha256':'1'*64,'run_id':value['run_id'],'profile_sha256':value['profile_sha256'],
                'source_receipt_sha256':value['source_receipt_sha256'],'ready_canonical_sha256':G.sha(G.canonical(value)),
                'control_receipt':{'path':str(path),'sha256_raw':G.sha(raw)}}
        config=self.config if callback else replace(self.config,callback_operator_sha256=None)
        with patch.object(G,'ActualClockChannel',ExactClock),patch.object(G,'ThreadPoolExecutor',ImmediateExecutor),\
             patch.object(fixtures.api,'collect_root_prefix_v3',side_effect=source):
            self.outcome=G.collect_api_development_v4g(f.source_path,expected_source_sha256=f.source_sha,
                connections=[('SOC',fixtures.Connection()),('INTERNAL',self.wire)],config=config,
                policy_raw=self.raw,expected_policy_sha256=G.sha(self.raw),output_directory=f.root/'G',
                on_ready_callback=ready if callback else None,wall_ns=f.timer.wall,perf_counter=f.timer.perf,sleep=f.timer.sleep)
        o=self.outcome
        self.pins={'expected_artifact_inventory_sha256':o.artifact_inventory_sha256,
                   'expected_admission_inventory_sha256':o.admission_inventory_sha256,
                   'expected_profile_sha256':o.profile_sha256,'expected_policy_sha256':G.sha(self.raw)}
        return o
    def complete(self,o):
        if o.status!=G.COMPLETE:self.fail((o.directory/'result.json').read_text())
    def test_no_gap_genuine_full_factory_exact40_and_original_receipts(self):
        o=self.capture();self.complete(o);batch=G.verify_api_development_collection_v4g(o.directory,**self.pins)
        self.assertIs(type(batch),fixtures.api.VerifiedAPIBatchV3)
        self.assertEqual(batch.authorized_record()['raw_acquisition_count'],40)
        self.assertEqual(batch.authorized_record()['all_record_count'],1)
        self.assertEqual(len(self.f.calls),40)
        self.assertEqual([x['query_id']for x in self.wire.sent if'query_id'in x],list(range(1,43)))
        a=json.loads((o.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(len(a['opportunities']),40);self.assertEqual(a['clock_capsules'],41)
        self.assertEqual([x['actual_capture_index']for x in a['attempts']],list(range(40)))
        self.assertFalse(a['callback']['postlaunch65_verified_by_collector'])
        self.assertFalse(a['callback']['HTTP_exit_verified_by_collector'])
    def test_skip_has_no_capture_clock_or_signed_sequence_and_frozen_snapshots(self):
        o=self.capture(source_delay=1);self.complete(o)
        self.assertIs(type(G.verify_api_development_collection_v4g(o.directory,**self.pins)),fixtures.api.VerifiedAPIBatchV3)
        a=json.loads((o.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(a['actual_capture_count'],39);self.assertEqual(len(self.f.calls),39)
        self.assertEqual(a['opportunities'][2]['status'],'skipped_expired_opportunity')
        self.assertIsNone(a['opportunities'][2]['actual_capture_index'])
        self.assertEqual([x['signed_series_sequence']for x in a['attempts']],list(range(1,40)))
        self.assertEqual([x['query_id']for x in self.wire.sent if'query_id'in x],list(range(1,42)))
        first=json.loads((o.directory/'prefix-001-retention.json').read_bytes())
        resumed=json.loads((o.directory/'prefix-002-retention.json').read_bytes())
        self.assertEqual([x['nominal_slot_index']for x in first['opportunities_snapshot']],[0,1])
        self.assertEqual(resumed['opportunities_snapshot'][2]['status'],'skipped_expired_opportunity')
        self.assertEqual(resumed['opportunities_snapshot'][-1]['nominal_slot_index'],3)
    def test_RTT_deferral_preserves_RAW_until_later_actual_good_clock_no_retry(self):
        o=self.capture(slow_queries={4});self.complete(o)
        self.assertIs(type(G.verify_api_development_collection_v4g(o.directory,**self.pins)),fixtures.api.VerifiedAPIBatchV3)
        first=json.loads((o.directory/'poll-001/receipt.json').read_bytes())
        late=json.loads((o.directory/'clock-INTERNAL/clock-receipt-002.json').read_bytes())
        with self.assertRaisesRegex(ValueError,'covering_clock'):
            G.verify_api_development_prefix_v4g(o.directory,prefix_count=2,as_of_epoch=late['reference_received_epoch']-.0001,**self.pins)
        b=G.verify_api_development_prefix_v4g(o.directory,prefix_count=2,as_of_epoch=late['reference_received_epoch'],**self.pins)
        self.assertEqual(b.authorized_record()['events'][0]['raw_receipt_epoch'],first['reference_received_epoch'])
        self.assertEqual(b.authorized_record()['events'][0]['proof_complete_epoch'],late['reference_received_epoch'])
        self.assertEqual(len(self.f.calls),40)
    def test_deferred_bootstrap0_stays_actual_empty_prefix_before_READY(self):
        o=self.capture(slow_queries={3},quiet_until_READY=True);self.complete(o)
        G.verify_api_development_collection_v4g(o.directory,**self.pins)
        ready=json.loads((o.directory/'READY.json').read_bytes())
        self.assertEqual(ready['bootstrap0_actual_capture_index'],0)
        self.assertEqual(ready['genuine_empty_prefix_capture_count'],2)
        self.assertEqual(len(self.f.calls),40);self.assertEqual(len(self.f.ready),1)
    def test_terminal_missing_is_PARTIAL_and_earlier_positive_prefix_remains_genuine(self):
        o=self.capture(source_delay=38);self.assertEqual(o.status,G.PARTIAL)
        with self.assertRaisesRegex(ValueError,'PARTIAL'):
            G.verify_api_development_collection_v4g(o.directory,**self.pins)
        self.assertIs(type(G.verify_api_development_prefix_v4g(o.directory,prefix_count=39,**self.pins)),fixtures.api.VerifiedAPIBatchV3)
        self.assertEqual(len(self.f.calls),39)
    def test_terminal_late_handoff_is_PARTIAL_no_extra_query(self):
        o=self.capture(source_delay=39);self.assertEqual(o.status,G.PARTIAL)
        with self.assertRaisesRegex(ValueError,'PARTIAL'):
            G.verify_api_development_collection_v4g(o.directory,**self.pins)
        self.assertEqual(len(self.f.calls),40);self.assertEqual(len([x for x in self.wire.sent if'query_id'in x]),42)
    def test_non_RTT_clock_failure_HARD_HOLD_is_not_a_schedulable_skip(self):
        o=self.capture(wrong_boot=4);self.assertEqual(o.status,'HOLD');self.assertEqual(len(self.f.calls),2)
        self.assertTrue((o.directory/'clock-INTERNAL/reply-004.raw').exists())
        with self.assertRaisesRegex(ValueError,'HARD_HOLD'):
            G.verify_api_development_collection_v4g(o.directory,**self.pins)
    def test_quality80p25_does_not_extend_nominal78_client_horizon_and_policy_limits(self):
        o=self.capture();self.complete(o)
        s=json.loads((o.directory/'schedule.json').read_bytes());ready=json.loads((o.directory/'READY.json').read_bytes())
        self.assertEqual(s['last_scheduled_capture_epoch'],s['reference_anchor_epoch']+78)
        self.assertEqual(s['uniform_terminal_quality_deadline_epoch'],s['reference_anchor_epoch']+80.25)
        self.assertEqual(ready['last_scheduled_capture_epoch'],s['last_scheduled_capture_epoch'])
        for change in({'maximum_clock_RTT_seconds':.3},{'uniform_quality_handoff_seconds':2.},{'nominal_opportunities':41},
                       {'READY_minimum_remaining_seconds':65},{'client_wall_seconds':65}):
            with self.assertRaises(ValueError):replace(G.CollectionPolicyV4g(),**change).validate()
    def test_component_configuration_roundtrip_preserves_component_identity_and_source_factory(self):
        component='a2d4c871-22a0-4bd1-a65f-cad8d65d6659'
        capture='d8914476-c6f2-4a4f-a238-5a209a3b9177'
        reference='Windows-GetSystemTimePreciseAsFileTime-DEV-V4'
        self.config=G.ComponentCollectionConfigV4g(**{**asdict(self.config),'run_id':capture,
            'planned_arm_label':'component-'+component,'reference_clock_id':reference},
            component_id=component,capture_root_id=capture).validate()
        self.f.config=replace(self.f.config,reference_clock_id=reference)
        o=self.capture();self.complete(o)
        batch=G.verify_api_development_collection_v4g(o.directory,**self.pins)
        self.assertIs(type(batch),fixtures.api.VerifiedAPIBatchV3)
        self.assertEqual(batch.authorized_record()['run_id'],capture)
        saved=json.loads((o.directory/'reservation.json').read_bytes())['config']
        self.assertEqual(saved['planned_arm_label'],'component-'+component)
        self.assertEqual(saved['component_id'],component);self.assertEqual(saved['capture_root_id'],capture)
        self.assertIs(type(G.configuration_from_record(saved)),G.ComponentCollectionConfigV4g)
        ready=json.loads((o.directory/'READY.json').read_bytes())
        self.assertEqual(ready['planned_arm_label'],saved['planned_arm_label'])
        for bad in ({**saved,'capture_root_id':component},{**saved,'component_id':True},
                    {**saved,'planned_arm_label':'own-1'},{**saved,'reference_clock_id':'other-clock'},
                    {k:v for k,v in saved.items()if k!='component_id'}):
            with self.assertRaises((ValueError,TypeError)):
                G.configuration_from_record(bad)

if __name__=='__main__':unittest.main(verbosity=2)
