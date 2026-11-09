"""Actual bounded FIFO + genuine signed software factory paths; no VM."""
from dataclasses import asdict,replace
import importlib.util
import json
from pathlib import Path
import sys
import tempfile
from threading import Event
import time
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB/'deployment/eve-ng-operator'))
import native_development_collection_v4i as collection
import native_retention_writer_v4h as retention
from native_clock_channel_v4 import canonical,durable_write,sha
spec=importlib.util.spec_from_file_location('I_signed_D_fixtures',LAB/'tests/test_native_development_collection_v4d.py')
fixture=importlib.util.module_from_spec(spec);spec.loader.exec_module(fixture)
engine=fixture.comparison


class NativeBoundedWriterV4iTests(unittest.TestCase):
    def test_real_038_metadata_write_overlaps_next_source_slot_without_early_callback(self):
        started=Event();times={}
        with tempfile.TemporaryDirectory()as folder:
            def write(query,pair):
                times['start'+str(query)]=time.perf_counter()
                if query==0:started.set();time.sleep(.38)
                durable_write(Path(folder)/f'pair-{query}.json',canonical(pair))
                return {'query_index':query,'full_pair_finished_monotonic_seconds':time.perf_counter()}
            writer=retention.NativePairRetentionWriterV4h(write)
            self.addCleanup(lambda:writer.close(timeout_seconds=2))
            writer.submit(0,{'original_hash':'a'*64},deadline_monotonic=time.perf_counter()+1)
            self.assertTrue(started.wait(1))
            next_source_dispatch=time.perf_counter()
            self.assertNotIn(0,writer.completed())
            writer.submit(1,{'original_hash':'b'*64},deadline_monotonic=time.perf_counter()+1)
            self.assertTrue(writer.close(timeout_seconds=2))
            state=writer.snapshot();self.assertTrue(state['quiescent'])
            first=state['completion_records']['0']['full_pair_finished_monotonic_seconds']
            self.assertGreaterEqual(first-times['start0'],.37)
            self.assertLess(next_source_dispatch,first)
            self.assertGreaterEqual(times['start1'],first)
            self.assertEqual(state['completed_queries'],[0,1])

    def test_one_queued_plus_one_active_backpressure_never_forges_third_pair(self):
        active=Event();release=Event()
        def write(query,pair):
            active.set();self.assertTrue(release.wait(2));return {'query_index':query}
        writer=retention.NativePairRetentionWriterV4h(write)
        try:
            writer.submit(0,{},deadline_monotonic=time.perf_counter()+1);self.assertTrue(active.wait(1))
            writer.submit(1,{},deadline_monotonic=time.perf_counter()+1)
            with self.assertRaisesRegex(ValueError,'backpressure_no_catchup'):
                writer.submit(2,{},deadline_monotonic=time.perf_counter()+.03)
            self.assertEqual(writer.snapshot()['submitted_queries'],[0,1])
        finally:release.set();self.assertTrue(writer.close(timeout_seconds=2))
        self.assertEqual(writer.snapshot()['completed_queries'],[0,1])

    def test_writer_exception_accounts_cancelled_queue_without_callback_or_entry(self):
        active=Event();release=Event();called=[]
        def write(query,pair):
            called.append(query);active.set();self.assertTrue(release.wait(2));raise ValueError('constructed_fsync_failure')
        writer=retention.NativePairRetentionWriterV4h(write)
        writer.submit(0,{},deadline_monotonic=time.perf_counter()+1);self.assertTrue(active.wait(1))
        writer.submit(1,{},deadline_monotonic=time.perf_counter()+1);release.set()
        self.assertTrue(writer.close(timeout_seconds=2));state=writer.snapshot()
        self.assertTrue(state['quiescent']);self.assertEqual(called,[0])
        self.assertEqual(state['completed_queries'],[]);self.assertEqual(state['cancelled_queries'],[1])
        self.assertEqual(state['failure']['reason'],'constructed_fsync_failure')
        with self.assertRaisesRegex(ValueError,'writer_failed'):writer.completed()


class NativeCollectionV4iTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):fixture.NativeV4dAdapterTests.setUpClass()
    @classmethod
    def tearDownClass(cls):fixture.NativeV4dAdapterTests.tearDownClass()

    def setUp(self):
        self.d=fixture.NativeV4dAdapterTests('runTest');self.d.setUp();self.addCleanup(self.d.doCleanups)
        self.f=self.d.f;self.policy=collection.NativeCollectionPolicyV4i()
        # A software source read is inside its original request/first-receipt
        # bracket, not exactly on both boundaries. At Unix epoch scale the
        # genuine clock interval's two float operations can round by one ULP;
        # zero synthetic transit made otherwise valid I/J fixtures depend on
        # thread scheduling. Record both 1ms wire legs and their real virtual
        # qpc duration; the production clock admission remains unchanged.
        self.f.software_wire_transit_seconds=.001
        self.raw=canonical(asdict(self.policy))+b'\n';self.config=collection.NativeCollectionConfigV4i(**asdict(self.d.config))
        self.bootstrap_delay=2.;self.final_metadata_delay=0.;self.raw_delay=0.;self.fail_close=None
        self.sleep_pace=.001;self.metadata_real_wait={};self.source_hook=None
        self.writer_class=retention.NativePairRetentionWriterV4h;self.pool_class=collection.ThreadPoolExecutor
        self.workers=[];self.overlap_next=None;self.delay_metadata_pair=None
        def client_clock(query):
            now=self.f.timer.perf()
            return {'accepted':True,'reference_before_epoch':now,'reference_after_epoch':now,'qpc_duration_ns':0,
                'qemu_binding':{'software_USERS_PID':990},'native':{'query_id':query,'native_epoch':now,
                'native_monotonic_ns':self.f.timer.wall(),'boot_id':'software-USERS-boot'}}
        self.f.controller.clock_sample=client_clock

    def collect(self):
        original_verify=collection.layout.verify_open_prefix;owner=self
        def qualify(*args):
            value=original_verify(*args);self.f.timer.sleep(self.bootstrap_delay);return value
        worker=self.d.worker_class();original_poll=self.f.poll
        def source_poll(query,connection,**kwargs):
            asset=query['asset_id'];index=self.f.calls[asset]
            if self.source_hook is not None:self.source_hook(asset,index)
            value=original_poll(query,connection,**kwargs)
            if self.raw_delay and query['asset_id']=='INTERNAL'and self.f.calls['INTERNAL']==2:
                self.f.timer.sleep(self.raw_delay)
            return value
        self.f.poll=source_poll
        base_writer=self.writer_class
        class Writer(base_writer):
            def __init__(self,retain,**kwargs):
                def actual_callback(query,pair):
                    if query in owner.metadata_real_wait:
                        active,release,seconds=owner.metadata_real_wait[query]
                        active.set()
                        if not release.wait(3):raise ValueError('test_next_source_dispatch_not_observed')
                        time.sleep(seconds)
                    if query==21 and owner.final_metadata_delay:owner.f.timer.sleep(owner.final_metadata_delay)
                    if owner.delay_metadata_pair is not None and query==owner.delay_metadata_pair[0]:
                        owner.delay_metadata_pair[1].set()
                        if not owner.delay_metadata_pair[2].wait(8):raise ValueError('test_metadata_gate_not_released')
                    return retain(query,pair)
                super().__init__(actual_callback,**kwargs);owner.workers.append(self)
        self.d.fail_close=self.fail_close
        # Cooperative software clock: virtual source slots give the REAL
        # filesystem writer CPU time. No live timing or speedup is inferred.
        def sleep(seconds):self.f.timer.sleep(seconds);time.sleep(self.sleep_pace)
        with patch.object(collection,'_providers',return_value=engine),patch.object(engine,'_validate_connections'),\
                patch.object(engine,'actual_baseline',self.f.baseline),patch.object(collection.layout,'verify_open_prefix',qualify),\
                patch.object(collection.previous.transport,'PersistentNativeRootV4c',worker),\
                patch.object(collection.retention,'NativePairRetentionWriterV4h',Writer),\
                patch.object(collection,'ThreadPoolExecutor',self.pool_class):
            return collection.collect_native_development_v4i(self.f.source,expected_source_sha256=sha(self.f.source_raw),
                connections=self.f.connections,config=self.config,policy_raw=self.raw,expected_policy_sha256=sha(self.raw),
                output_directory=self.f.root/'I',client_controller=self.f.controller,wall_ns=self.f.timer.wall,
                perf_ns=self.f.timer.wall,perf_counter=self.f.timer.perf,sleep=sleep)

    def pins(self,result):
        return dict(expected_artifact_inventory_sha256=result.artifact_inventory_sha256,
            expected_admission_inventory_sha256=result.admission_inventory_sha256,
            expected_native_profile_sha256=result.native_profile_sha256,
            expected_transport_profile_sha256=result.transport_profile_sha256,expected_policy_sha256=sha(self.raw))
    def verify(self,result):
        with patch.object(collection,'_providers',return_value=engine):
            return collection.verify_native_development_collection_v4i(result.directory,**self.pins(result))
    def assert_complete(self,result):
        if result.status=='HOLD':self.fail((result.directory/'result.json').read_text())

    def test_closed_async_policy_keeps_original_source_clock_client_and_queue_limits(self):
        p=collection.NativeCollectionPolicyV4i.from_bytes(self.raw,sha(self.raw))
        self.assertEqual((p.total_queries_per_asset,p.clock_capsules_per_asset,p.active_period_seconds),(22,23,2.))
        self.assertEqual((p.retention_queue_capacity_pairs,p.retention_writer_threads),(1,1))
        self.assertEqual((p.source_epoch_max_seconds,p.worker_external_timeout_seconds,p.client_parent_physical_seconds),(60,90,57))
        for key,value in [('retention_queue_capacity_pairs',2),('maximum_start_jitter_seconds',.3),('source_epoch_max_seconds',61)]:
            with self.subTest(key=key),self.assertRaises(ValueError):replace(p,**{key:value}).validate()

    def test_software_first_receipt_brackets_native_read_at_epoch_float_boundary(self):
        # This exact clock interval reconstructs the zero-transit upper bound
        # one epoch ULP below the read, despite offset+uncertainty being zero.
        offset=-.009999871253967285;uncertainty=.009999871253967285
        self.f.timer.ns=1700000001924024384
        folder=self.f.root/'software-transit-boundary';folder.mkdir()
        source=self.f.f.profile['native_delegated_admission_v3']['sources']['DMZ']
        raw,receipt_raw=self.f.poll({'asset_id':'DMZ','source_start_epoch':source['source_start_epoch']},
            self.f.connections['DMZ'],expected_host_key_fingerprint='software-only',
            reference_clock_id='fixture-clock',output_directory=folder)
        capture=json.loads(raw);receipt=json.loads(receipt_raw)
        read=capture['read_started_epoch']
        self.assertEqual(read,1700000001.9250243)
        self.assertLess(read+offset+uncertainty,read)
        self.assertGreater(read-receipt['reference_before_epoch'],.0009)
        self.assertGreater(receipt['reference_received_epoch']-capture['read_completed_epoch'],.0009)
        self.assertEqual(receipt['qpc_duration_ns'],2_000_000)
        self.assertLessEqual(receipt['reference_before_epoch'],read+offset+uncertainty)
        self.assertLessEqual(capture['read_completed_epoch']+offset-uncertainty,
                             receipt['reference_received_epoch'])
        self.assertEqual((folder/'capture.json').read_bytes(),raw)
        self.assertEqual((folder/'receipt.json').read_bytes(),receipt_raw)

    def test_genuine_full_factory_after_actual_FIFO_exit_order_and_first_originals(self):
        result=self.collect();self.assert_complete(result);batch=self.verify(result)
        self.assertIs(type(batch),fixture.fixture.evidence.VerifiedNativeV3Series)
        self.assertFalse(batch.authorized_record()['pending']);self.assertEqual(self.f.calls,{'DMZ':22,'INTERNAL':22})
        state=json.loads((result.directory/'retention-writer-exit.json').read_bytes())
        self.assertTrue(state['actual_thread_exited']);self.assertTrue(state['quiescent'])
        self.assertEqual(state['completed_queries'],list(range(22)))
        self.assertEqual(len(list(result.directory.glob('poll-*/capture.json'))),44)
        self.assertFalse(list((result.directory/'series').glob('capture-*.json')))
        self.assertEqual(self.f.controller.released,1)

    def test_source_pair_handoff_over2p25_HOLD_without_later_query_or_catchup(self):
        # Delay the parent's receipt only after BOTH original source/postclock
        # futures completed. Advancing the shared software clock from inside
        # INTERNAL's source poll could instead inflate DMZ's concurrent clock
        # RTT and correctly trigger that earlier, different HOLD.
        owner=self;original_pool=collection.ThreadPoolExecutor
        class HandoffDelayedPool(original_pool):
            def submit(pool,fn,*args,**kwargs):
                future=super().submit(fn,*args,**kwargs)
                if fn.__name__!='poll'or args[:2]!=('INTERNAL',1):return future
                class OnceDelayedResult:
                    delayed=False
                    def done(self):return future.done()
                    def result(self,timeout=None):
                        value=future.result(timeout=timeout)
                        if not self.delayed:
                            owner.assertEqual(value[0]['status'],'captured')
                            owner.assertEqual(owner.f.calls,{'DMZ':2,'INTERNAL':2})
                            owner.f.timer.sleep(2.4);self.delayed=True
                        return value
                return OnceDelayedResult()
        self.pool_class=HandoffDelayedPool
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':2,'INTERNAL':2})
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(outcome['failure']['reason'],'I_fixed_active_cadence_overrun_no_catchup')
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertTrue(all(v['status']=='captured'for v in account['attempts']if v['query_index']==1))
        self.assertEqual(sum(v['status']=='not_attempted_after_HOLD'for v in account['attempts']),40)
        with self.assertRaisesRegex(ValueError,'incomplete_I'):self.verify(result)

    def test_original_active_clock_jump_holds_before_pair_handoff_deadline(self):
        # Preserve a deterministic counterexample to the original fixture:
        # DMZ has recorded SAMPLE4's reference-before time when INTERNAL's
        # unchanged raw-delay stimulus advances the global virtual clock.
        # Production must reject that clock interval before the cadence gate.
        entered=Event();jump_done=Event();self.raw_delay=2.4
        clock_class=type(self.f.connections['DMZ'])
        original_write,original_sleep=clock_class.write,self.f.timer.sleep
        def sleep(seconds):
            value=original_sleep(seconds)
            if seconds==2.4:jump_done.set()
            return value
        def hook(asset,index):
            if asset=='INTERNAL'and index==1:
                if not entered.wait(5):raise AssertionError('controlled_DMZ_active_postclock_not_reached')
        def write(connection,text):
            if connection is self.f.connections['DMZ']and json.loads(text).get('query_id')==4:
                entered.set()
                if not jump_done.wait(5):raise AssertionError('controlled_INTERNAL_active_clock_jump_not_reached')
            return original_write(connection,text)
        self.f.timer.sleep=sleep;self.source_hook=hook
        try:
            with patch.object(clock_class,'write',write):result=self.collect()
        finally:jump_done.set()
        self.assertEqual(result.status,'HOLD');self.assertEqual(self.f.calls,{'DMZ':2,'INTERNAL':2})
        outcome=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(outcome['failure']['reason'],'I_native_poll_failed_originals_retained')
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        dmz=next(v for v in account['attempts']if v['asset_id']=='DMZ'and v['query_index']==1)
        self.assertEqual(dmz['reason'],'native_clock_uncertain_or_reference_step')
        self.assertEqual(sum(v['status']=='not_attempted_after_HOLD'for v in account['attempts']),40)
        receipt=json.loads((result.directory/'clock-DMZ/reply-004-receipt.json').read_bytes())
        self.assertGreater(receipt['qpc_duration_ns']/1e9,2.25)
        with self.assertRaisesRegex(ValueError,'incomplete_I'):self.verify(result)

    def test_actual_collector_next_poll_overlaps038_writer_after2197_source_handoff(self):
        owner=self;active=Event();next_source=Event();seen=[]
        self.sleep_pace=.01;self.metadata_real_wait={1:(active,next_source,.38)}
        original_pool=collection.ThreadPoolExecutor
        class DelayedPool(original_pool):
            def submit(self,fn,*args,**kwargs):
                future=super().submit(fn,*args,**kwargs)
                if fn.__name__!='poll'or args[:2]!=('INTERNAL',1):return future
                class OnceDelayedResult:
                    delayed=False
                    def done(self):return future.done()
                    def result(self,timeout=None):
                        result=future.result(timeout=timeout)
                        if not self.delayed:
                            # Both real software query/post-clock Futures have
                            # completed; emulate a2.197s source handoff outside
                            # clock brackets. It remains below2+.25.
                            owner.f.timer.sleep(2.197);self.delayed=True
                        return result
                return OnceDelayedResult()
        self.pool_class=DelayedPool
        def hook(asset,index):
            if index==2:
                self.assertTrue(active.wait(2))
                self.assertNotIn(1,self.workers[0].completed())
                seen.append((asset,self.f.timer.perf()));next_source.set()
        self.source_hook=hook
        result=self.collect();self.assert_complete(result);self.verify(result)
        self.assertEqual({a for a,_ in seen},{'DMZ','INTERNAL'})
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        one=next(a for a in account['attempts']if a['query_index']==1)
        two=next(a for a in account['attempts']if a['query_index']==2)
        self.assertLess(two['dispatch_monotonic_seconds'],one['full_pair_finished_monotonic_seconds'])
        self.assertLessEqual(two['active_dispatch_jitter_seconds'],.25)

    def test_final_writer_drain_still_inside3p5_tail_or_HOLD(self):
        self.final_metadata_delay=3.6;result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.f.calls,{'DMZ':22,'INTERNAL':22})
        value=json.loads((result.directory/'result.json').read_bytes())
        self.assertEqual(value['failure']['reason'],'I_actual_final_poll_or_clock_consumed_reserved_source_margin')
        with self.assertRaisesRegex(ValueError,'incomplete_I'):self.verify(result)

    def test_source_failure_is_not_enqueued_as_success_and_all_owned_paths_close(self):
        self.f.fail_poll=('INTERNAL',2);result=self.collect();self.assertEqual(result.status,'HOLD')
        state=json.loads((result.directory/'retention-writer-exit.json').read_bytes())
        self.assertEqual(state['submitted_queries'],[0,1]);self.assertEqual(state['completed_queries'],[0,1])
        self.assertFalse((result.directory/'pair-002-retention.json').exists())
        self.assertTrue((result.directory/'poll-002-INTERNAL/capture.json').exists())
        self.assertTrue(state['quiescent']);self.assertTrue(all(w.closed for w in self.d.workers.values()))
        with self.assertRaisesRegex(ValueError,'incomplete_I'):self.verify(result)

    def test_pending_actual_writer_never_seals_or_returns_full_inventory(self):
        active=Event();release=Event();self.delay_metadata_pair=(1,active,release)
        try:
            result=self.collect();self.assertEqual(result.status,'HOLD')
            self.assertTrue(active.is_set());self.assertIsNone(result.artifact_inventory_sha256)
            self.assertFalse((result.directory/'sealed-artifact-inventory.json').exists())
            outcome=json.loads((result.directory/'result.json').read_bytes())
            self.assertTrue(outcome['no_seal_while_query_or_writer_may_write'])
            self.assertFalse(outcome['metadata_writer_quiescent'])
        finally:
            release.set()
            for writer in self.workers:self.assertTrue(writer.close(timeout_seconds=3))

    def test_prefix_original_factories_never_backdate_actual_writer_or_final_drain(self):
        import development_prefix_replay_v4i as prefix
        result=self.collect();self.assert_complete(result)
        with patch.object(collection,'_providers',return_value=engine):
            recipe=prefix.build_prefix_reservation(result.directory,family='native_delegated',verification_pins=self.pins(result))
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        writer=json.loads((result.directory/'retention-writer-exit.json').read_bytes())
        published={v['query_index']:v['reference_epoch']for v in writer['events']if v['kind']=='retention_completed'}
        for i,p in enumerate(recipe.provenance['prefixes']):
            floor=max([published[i]]+[v['full_pair_finished_reference_epoch']for v in account['attempts']if v['query_index']==i])
            if i==21:floor=max(floor,account['retention_drain_finished_reference_epoch'])
            self.assertGreaterEqual(p['logical_callback_epoch'],floor)
        self.assertEqual(recipe.provenance['prefixes'][-1]['source_clock_pairs_by_asset'],{'DMZ':23,'INTERNAL':23})
        self.assertTrue(recipe.provenance['native_I_bounded_FIFO_retention_and_final_actual_exit_floor'])
        logical=recipe.run().authorized_record()['logical_result'];self.assertEqual(logical['refusals'],[])


class NativeClockCapsuleFIFOTests(unittest.TestCase):
    """Real original sample/capsule methods over bounded software clock wire."""
    def make(self, root, connection_class=None):
        import native_clock_capsule_fifo_v4i as adapter
        base=fixture.fixture
        timer=base.Timer();connection=(connection_class or base.ClockConnection)(timer,'fixture-boot')
        channel=base.clock.ActualClockChannel(connection,'DMZ','fixture-boot',Path(root)/'clock',
            'fixture-clock',wall_ns=timer.wall,perf_ns=timer.wall)
        wrapped=adapter.CapsuleFIFOClockV4i(channel)
        wrapped.sample();wrapped.sample();wrapped.capsule()
        return adapter,wrapped,timer,connection

    def test_original_sample_method_and_three_primary_writes_remain_exact(self):
        import native_clock_channel_v4 as clock
        with tempfile.TemporaryDirectory()as temp:
            adapter,channel,timer,connection=self.make(temp)
            self.assertEqual(sha(Path(clock.__file__).read_bytes()),adapter.ORIGINAL_CLOCK_SHA)
            channel.sample();snapshot=channel.freeze_post_sample(0)
            for name in ('query-003.json','reply-003.raw','reply-003-receipt.json'):
                self.assertTrue((channel.directory/name).is_file())
            self.assertFalse((channel.directory/'clock-001.json').exists())
            self.assertEqual(snapshot['capsule_index'],1)
            channel.commit_frozen_capsule(snapshot);channel.close()
            self.assertTrue(connection.closed)

    def test_0736_capsule_fsync_overlaps_next_sample_without_future_leak_or_early_callback(self):
        import native_clock_channel_v4 as clock
        active=Event();release=Event();seen={}
        with tempfile.TemporaryDirectory()as temp:
            adapter,channel,timer,connection=self.make(temp)
            channel.sample();first=channel.freeze_post_sample(0)
            original=clock.durable_write
            def delayed(path,raw):
                if Path(path).name=='clock-001.json':
                    active.set();self.assertTrue(release.wait(2))
                    original(path,raw);timer.sleep(.736)
                else:original(path,raw)
            def retain(query,pair):
                committed=channel.commit_frozen_capsule(pair['snapshot'])
                seen[query]=committed
                return dict(committed,full_pair_finished_reference_epoch=timer.perf())
            writer=retention.NativePairRetentionWriterV4h(retain)
            try:
                with patch.object(clock,'durable_write',delayed):
                    writer.submit(0,{'snapshot':first},deadline_monotonic=time.perf_counter()+1)
                    self.assertTrue(active.wait(1));self.assertEqual(writer.completed(),{})
                    before=time.perf_counter();channel.sample();second=channel.freeze_post_sample(1)
                    self.assertLess(time.perf_counter()-before,.5)
                    self.assertNotEqual(first['samples'][-1],second['samples'][-1])
                    with self.assertRaisesRegex(ValueError,'requires_exited_capsule_writer'):channel.close()
                    writer.submit(1,{'snapshot':second},deadline_monotonic=time.perf_counter()+1)
                    release.set();self.assertTrue(writer.close(timeout_seconds=3))
                self.assertEqual(writer.snapshot()['completed_queries'],[0,1])
                one=json.loads((channel.directory/'clock-001.json').read_bytes())
                two=json.loads((channel.directory/'clock-002.json').read_bytes())
                self.assertEqual(one['samples'][-1],first['samples'][-1])
                self.assertEqual(two['samples'][-1],second['samples'][-1])
                self.assertGreaterEqual(seen[0]['capsule_received_reference_epoch']-
                                        seen[0]['capsule_commit_started_reference_epoch'],.736-1e-6)
                self.assertGreaterEqual(seen[0]['capsule_both_files_durable_reference_epoch'],
                                        seen[0]['capsule_received_reference_epoch'])
                channel.close();self.assertTrue(connection.closed)
            finally:
                release.set();writer.close(timeout_seconds=2)

    def test_changed_snapshot_wrong_query_and_duplicate_capsule_refused(self):
        import copy
        with tempfile.TemporaryDirectory()as temp:
            _,channel,_,_=self.make(temp);channel.sample();packet=channel.freeze_post_sample(0)
            for field,value in [('query_index',1),('capsule_index',2),('boot_id','other')]:
                changed=copy.deepcopy(packet);changed[field]=value
                with self.assertRaises(ValueError):channel.commit_frozen_capsule(changed)
            changed=copy.deepcopy(packet);changed['samples'][-1]['native_epoch']+=1
            with self.assertRaises(ValueError):channel.commit_frozen_capsule(changed)
            channel.commit_frozen_capsule(packet)
            with self.assertRaises(ValueError):channel.commit_frozen_capsule(packet)
            channel.close()

    def test_bad_reply_and_slow_RPC_keep_actual_raw_and_first_receipt(self):
        base=fixture.fixture
        class Bad(base.ClockConnection):
            fault=None
            def write(self,text):
                super().write(text)
                packet=json.loads(text)
                if packet.get('query_id')==3:
                    if self.fault=='malformed':self.output[-1]=b'{bad-json}\n'
                    elif self.fault=='wrongboot':
                        value=json.loads(self.output[-1]);value['boot_id']='other';self.output[-1]=canonical(value)+b'\n'
                    elif self.fault=='slow':self.timer.sleep(.3)
        for fault in ('malformed','wrongboot','slow'):
            with self.subTest(fault=fault),tempfile.TemporaryDirectory()as temp:
                Bad.fault=fault
                _,channel,_,_=self.make(temp,Bad)
                with self.assertRaises(ValueError):channel.sample()
                self.assertTrue((channel.directory/'reply-003.raw').exists())
                self.assertTrue((channel.directory/'reply-003-receipt.json').exists())
                self.assertEqual(len(channel.capsules),1);channel.close()

    def test_capsule_write_failure_cancels_queue_and_permits_close_only_after_writer_exit(self):
        import native_clock_channel_v4 as clock
        active=Event();release=Event()
        with tempfile.TemporaryDirectory()as temp:
            _,channel,_,connection=self.make(temp)
            channel.sample();one=channel.freeze_post_sample(0)
            original=clock.durable_write
            def failed(path,raw):
                if Path(path).name=='clock-001.json':
                    active.set();self.assertTrue(release.wait(2));raise OSError('injected_capsule_fsync_failure')
                return original(path,raw)
            def retain(query,pair):
                channel.commit_frozen_capsule(pair['snapshot']);return {'query_index':query}
            writer=retention.NativePairRetentionWriterV4h(retain)
            try:
                with patch.object(clock,'durable_write',failed):
                    writer.submit(0,{'snapshot':one},deadline_monotonic=time.perf_counter()+1)
                    self.assertTrue(active.wait(1));channel.sample();two=channel.freeze_post_sample(1)
                    writer.submit(1,{'snapshot':two},deadline_monotonic=time.perf_counter()+1)
                    release.set();self.assertTrue(writer.close(timeout_seconds=3))
                state=writer.snapshot();self.assertTrue(state['quiescent'])
                self.assertEqual(state['completed_queries'],[]);self.assertEqual(state['cancelled_queries'],[1])
                self.assertFalse((channel.directory/'clock-receipt-001.json').exists())
                self.assertEqual(len(channel.capsules),1);channel.close();self.assertTrue(connection.closed)
            finally:release.set();writer.close(timeout_seconds=2)


if __name__=='__main__':unittest.main()



