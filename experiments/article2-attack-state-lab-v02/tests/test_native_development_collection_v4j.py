"""J schedule gaps over the real signed SOFTWARE native proof factories."""
from dataclasses import asdict, replace
import json
from pathlib import Path
import sys
import types
from threading import Event
import unittest
from unittest.mock import patch

LAB=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(LAB/'deployment/eve-ng-operator'),str(Path(__file__).resolve().parent)]
import native_development_collection_v4j as collection
import test_native_development_collection_v4i as original_tests


class NativeCollectionV4jTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):original_tests.NativeCollectionV4iTests.setUpClass()
    @classmethod
    def tearDownClass(cls):original_tests.NativeCollectionV4iTests.tearDownClass()

    def setUp(self):
        self.h=original_tests.NativeCollectionV4iTests('runTest');self.h.setUp()
        self.addCleanup(self.h.doCleanups)
        self.h.policy=collection.NativeCollectionPolicyV4j()
        self.h.raw=collection.canonical(asdict(self.h.policy))+b'\n'
        self.h.config=collection.NativeCollectionConfigV4j(**asdict(self.h.d.config))
        # The two software clock channels share one virtual clock. Keep each
        # synthetic source start beyond its conservative <=.25s clock bracket,
        # rather than letting thread interleaving put a fake raw prefix before
        # enrollment origin. No genuine factory or production bound is changed.
        baseline=self.h.f.baseline
        def coherent_baseline(*args,**kwargs):
            self.h.f.timer.sleep(.3)
            return baseline(*args,**kwargs)
        self.h.f.baseline=coherent_baseline

    def delay_handoff(self,query,seconds):
        owner=self;pool=self.h.pool_class
        class DelayedHandoffPool(pool):
            def submit(self,fn,*args,**kwargs):
                future=super().submit(fn,*args,**kwargs)
                if fn.__name__!='poll' or args[:2]!=('INTERNAL',query):return future
                class Result:
                    delayed=False
                    def done(self):return future.done()
                    def result(self,timeout=None):
                        value=future.result(timeout=timeout)
                        if not self.delayed:
                            # Both real software source/clock Futures have
                            # completed. Delay their operator handoff outside
                            # the independent clock brackets, preserving every
                            # original first receipt and native proof byte.
                            owner.h.f.timer.sleep(seconds);self.delayed=True
                        return value
                return Result()
        self.h.pool_class=DelayedHandoffPool

    def collect(self):
        # Reuse the established genuine signed fixture/real FIFO harness. The
        # compatibility alias exists only inside this software test context.
        method=types.FunctionType(original_tests.NativeCollectionV4iTests.collect.__code__,
            dict(original_tests.NativeCollectionV4iTests.collect.__globals__,collection=collection))
        with patch.object(collection,'collect_native_development_v4i',collection.collect_native_development_v4j,create=True):
            return method(self.h)

    def verify(self,result):
        with patch.object(collection,'_providers',return_value=original_tests.engine):
            return collection.verify_native_development_collection_v4j(result.directory,**self.h.pins(result))

    def test_new_closed_profile_preserves_all_hard_source_client_clock_and_size_limits(self):
        p=collection.NativeCollectionPolicyV4j.from_bytes(self.h.raw,collection.sha(self.h.raw))
        self.assertNotEqual(p.kind,collection.parent.NativeCollectionPolicyV4i().kind)
        self.assertEqual((p.source_epoch_max_seconds,p.client_wall_seconds,p.worker_external_timeout_seconds),(60,25,90))
        self.assertEqual((p.total_queries_per_asset,p.clock_capsules_per_asset),(22,23))
        self.assertEqual((p.max_series_bytes,p.max_artifact_bytes),(134217728,285212672))
        for key,value in [('source_epoch_max_seconds',61),('maximum_start_jitter_seconds',.3),('max_total_events',10001),('client_wall_seconds',26)]:
            with self.subTest(key=key),self.assertRaises(ValueError):replace(p,**{key:value}).validate()

    def test_exact2374_handoff_skips_only_next_nominal_slot_without_extra_queries(self):
        ledger=collection.OpportunityLedgerV4j(0.)
        for slot in range(9):self.assertTrue(ledger.claim(slot,float(2*slot),slot+1))
        self.assertFalse(ledger.claim(9,18.374,10))
        self.assertTrue(ledger.claim(10,20.,10))
        self.assertEqual(ledger.records[9]['status'],'skipped_expired_opportunity')
        self.assertIsNone(ledger.records[9]['actual_query_index'])
        self.assertEqual(ledger.records[10]['actual_query_index'],10)
        self.assertEqual(ledger.records[10]['planned_slot_index'],10)
        with self.assertRaises(ValueError):ledger.claim(11,21.99,11)

    def test_genuine_no_gap_J_admission_and_quality_do_not_claim_formal_accuracy(self):
        result=self.collect();self.assertEqual(result.status,collection.COMPLETE,(result.directory/'result.json').read_text())
        batch=self.verify(result);self.assertIs(type(batch),original_tests.fixture.fixture.evidence.VerifiedNativeV3Series)
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(account['actual_query_count_per_asset'],22)
        quality=json.loads((result.directory/'source-quality.json').read_bytes())
        self.assertTrue(quality['opportunity_accounting_complete']);self.assertTrue(quality['all_nominal_active_slots_observed'])
        out=json.loads((result.directory/'result.json').read_bytes());self.assertFalse(out['formal_capture_authorized'])
        self.assertFalse(out['estimator_accuracy_or_GT_measured'])

    def test_real_collector_late_query9_preserves_positive_proof_and_skips_slot9(self):
        self.delay_handoff(9,2.374)
        result=self.collect();self.assertEqual(result.status,collection.COMPLETE,(result.directory/'result.json').read_text())
        batch=self.verify(result);self.assertTrue(batch.authorized_record()['events'])
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(account['actual_query_count_per_asset'],21)
        self.assertEqual(self.h.f.calls,{'DMZ':21,'INTERNAL':21})
        self.assertEqual([r['planned_slot_index']for r in account['opportunities']if r['status']=='skipped_expired_opportunity'],[9])
        self.assertEqual(account['opportunities'][10]['actual_query_index'],10)
        late=[a for a in account['attempts']if a['query_index']==9]
        self.assertTrue(all(a['late_successful_pair'] for a in late))
        self.assertTrue((result.directory/'poll-009-INTERNAL/capture.json').exists())
        self.assertEqual(account['clock_capsules'],{'DMZ':22,'INTERNAL':22})
        self.assertFalse(json.loads((result.directory/'source-quality.json').read_bytes())['all_nominal_active_slots_observed'])
        before=json.loads((result.directory/'pair-009-retention.json').read_bytes())
        after=json.loads((result.directory/'pair-010-retention.json').read_bytes())
        self.assertEqual([r['planned_slot_index']for r in before['opportunities_snapshot']],list(range(9)))
        self.assertEqual(after['opportunities_snapshot'][9]['status'],'skipped_expired_opportunity')
        self.assertEqual(after['opportunities_snapshot'][-1]['planned_slot_index'],10)

    def test_terminal_opportunity_skip_is_PARTIAL_never_full_source_horizon(self):
        self.delay_handoff(20,2.374)
        result=self.collect();self.assertEqual(result.status,collection.PARTIAL,(result.directory/'result.json').read_text())
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        self.assertEqual(account['opportunities'][20]['status'],'skipped_expired_opportunity')
        budget=json.loads((result.directory/'actual-completed-source-budget.json').read_bytes())
        self.assertFalse(budget['final_planned_opportunity_actually_captured'])
        with self.assertRaises(ValueError):self.verify(result)

    def test_source_failure_remains_HARD_HOLD_and_not_an_allowed_schedule_gap(self):
        self.h.f.fail_poll=('INTERNAL',2)
        result=self.collect();self.assertEqual(result.status,'HOLD')
        self.assertEqual(self.h.f.calls,{'DMZ':3,'INTERNAL':3})
        self.assertFalse((result.directory/'pair-002-retention.json').exists())
        with self.assertRaises(ValueError):self.verify(result)

    def test_clock_failure_before_bootstrap_does_not_release_client(self):
        with patch.object(original_tests.engine.ActualClockChannel,'sample',side_effect=ValueError('SOFTWARE_hard_clock_failure')):
            result=self.collect()
        self.assertEqual(result.status,'HOLD');self.assertEqual(self.h.f.controller.released,0)
        with self.assertRaises(ValueError):self.verify(result)

    def test_actual_worker_exit_failure_remains_HOLD_after_valid_source_queries(self):
        self.h.fail_close='INTERNAL';result=self.collect();self.assertEqual(result.status,'HOLD')
        with self.assertRaises(ValueError):self.verify(result)

    def test_committed_pair_one_asset_OS_start_pause_is_quality_not_half_pair_cancel(self):
        owner=self;other_finished=Event();pool=self.h.pool_class
        class PausedPool(pool):
            def submit(self,fn,*args,**kwargs):
                if fn.__name__=='poll' and args[:2]==('INTERNAL',1):
                    def late():
                        if not other_finished.wait(3):raise AssertionError('software_DMZ_pair_member_did_not_finish')
                        owner.h.f.timer.sleep(.6)
                        return fn(*args,**kwargs)
                    return super().submit(late)
                future=super().submit(fn,*args,**kwargs)
                if fn.__name__=='poll' and args[:2]==('DMZ',1):
                    future.add_done_callback(lambda done:other_finished.set())
                return future
        self.h.pool_class=PausedPool
        result=self.collect();self.assertEqual(result.status,collection.COMPLETE,(result.directory/'result.json').read_text())
        self.verify(result)
        account=json.loads((result.directory/'attempt-accounting.json').read_bytes())
        first=next(a for a in account['attempts']if a['asset_id']=='INTERNAL' and a['query_index']==1)
        self.assertTrue(first['late_worker_start'])
        self.assertGreater(first['dispatch_monotonic_seconds']-first['operator_submission_monotonic_seconds'],.25)
        self.assertEqual(account['opportunities'][0]['status'],'dispatched')
        self.assertEqual(self.h.f.controller.released,1)


if __name__=='__main__':unittest.main()
