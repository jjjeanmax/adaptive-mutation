"""SOFTWARE genuine K proof/typed quality/prefix boundaries, no VM or actual model."""
import copy,hashlib,importlib.util,json,pathlib,sys,types,unittest
from unittest.mock import patch
LAB=pathlib.Path(__file__).resolve().parents[1]
O=LAB/'deployment/eve-ng-operator'
sys.path[:0]=[str(O),str(LAB/'deployment/corporate-services-v4'),str(pathlib.Path(__file__).parent)]
import test_native_development_collection_v4k as fixture
import development_prefix_replay_v4k as prefix
quality=prefix.quality_module();runtime=prefix.runtime_module();OUTER=O/'native_development_collection_v4k.py';OUTER_SHA=hashlib.sha256(OUTER.read_bytes()).hexdigest()
assert OUTER_SHA=='ca1d390b3291d0d988d4c729b1c4b5c64dd94e71dff05c3721836a8b2606a380'

class KBridgeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.KSoftwareHarness.setUpClass();cls.harnesses=[]
        try:
            for gap in(False,True):
                h=fixture.KSoftwareHarness('runTest');h.setUp();cls.harnesses.append(h)
                if gap:
                    from quality_clock_fixture441 import pace_software_clock
                    pace_software_clock(h.h)
                    def repeated_native_activity(asset,index,h=h):
                        if index not in range(1,8):return
                        source=h.h.f.f;rows=source.native[asset];event=copy.deepcopy(next(r for r in rows if r['operation']=='discovery_action'));instant=h.h.f.timer.perf()-.01;delta=instant-event['occurred_epoch']
                        for name in event:
                            if name.endswith('epoch'):event[name]+=delta
                            elif name.endswith('monotonic_ns')or name=='monotonic_ns':event[name]+=round(delta*1e9)
                        rows.append(event);source.journals[asset]=source.journal(asset);origin=source.profile['native_delegated_admission_v3']['run_origin_epoch']+.2
                        source.audits[asset]+=source.syscall(63,100+index,instant-origin-.004,pid=223 if asset=='INTERNAL'else 123,ppid=200 if asset=='INTERNAL'else 100)
                    h.h.source_hook=repeated_native_activity;h.delay_handoff(3,4.374)
                result=h.collect()
                if result.status!=fixture.collection.COMPLETE:raise AssertionError((result.directory/'result.json').read_text())
                outer,_=quality._load_outer(OUTER,OUTER_SHA)
                with patch.object(outer,'_providers',return_value=fixture.original.engine):r=prefix.build_prefix_reservation(result.directory,verification_pins=h.h.pins(result),expected_outer_module_path=OUTER,expected_outer_module_sha256=OUTER_SHA)
                replay=r.run();projected=r.project(replay);bundle=(h,result,r,replay,projected)
                if gap:cls.gap=bundle
                else:cls.no=bundle
        except BaseException:
            cls.tearDownClass();raise
    @classmethod
    def tearDownClass(cls):
        for h in getattr(cls,'harnesses',[]):h.doCleanups()
        cls.harnesses=[];fixture.KSoftwareHarness.tearDownClass()
    def identity(self,q):
        value=q.record();return {**value['run'],'source_family':'native_delegated','session_source_epoch':value['source_epochs'][0],'public_entity_id':'SOFTWARE-entity','server_session_id':'SOFTWARE-SID','target_scope_id':'SOFTWARE-scope'}
    def test_genuine_K_capability_fresh_authority_and_distinct_lineage(self):
        q=self.no[2].source_quality;v=q.record();self.assertIs(type(q),quality.VerifiedSourceOpportunityQualityV4k);self.assertIsNot(type(q),quality.original.VerifiedSourceOpportunityQualityV4j);self.assertEqual(v['kind'],'verified_native_K_opportunity_quality_v1');self.assertTrue(v['new_K_acquisition_TCB_not_J_profile_alias']);self.assertEqual(v['outer_module_sha256'],OUTER_SHA);self.assertEqual(v['source_quality_record']['kind'],'actual_V4k_opportunity_quality_NOT_state_or_absence');self.assertFalse(v['formal_capture_authorized'])
        with self.assertRaisesRegex(ValueError,'factory_required'):quality.VerifiedSourceOpportunityQualityV4k(v,q.batch())
        with self.assertRaisesRegex(ValueError,'factory_required'):quality.VerifiedSourceOpportunityQualityV4k(v,q.batch(),_authority=quality.original._TOKEN)
    def test_no_gap_recipe_and_original_logical_replay_equal_frozen_J_arithmetic_after_K_admission(self):
        h,result,r,replay,projected=self.no
        import development_prefix_replay_v4j as parent
        # This is only a reference constructor's pure arithmetic. No J source
        # factory/token/profile is manufactured or declared to verify K bytes.
        arithmetic=types.FunctionType(parent.build_prefix_reservation.__code__,dict(parent.__dict__,quality_tools=types.SimpleNamespace(verify_source_quality=lambda *args,**kw:r.source_quality)))
        old=arithmetic(result.directory,verification_pins=h.h.pins(result),expected_outer_module_sha256=OUTER_SHA,tick_count=None)
        self.assertEqual(r.reservation_raw,old.reservation_raw);self.assertEqual(r.blobs,old.blobs)
        self.assertEqual(replay.authorized_record()['logical_result'],old.run().authorized_record()['logical_result'])
        self.assertEqual(replay.authorized_record()['logical_result']['refusals'],[]);self.assertEqual(len(r.source_quality.record()['actual_pairs']),22)
    def test_gap_dense_counts_frozen_snapshot_and_strict_tick_availability(self):
        q=self.gap[2].source_quality;v=q.record();self.assertEqual(len(v['actual_pairs']),20);before=v['actual_pairs'][3];after=v['actual_pairs'][4];self.assertEqual(before['planned_slot_index'],2);self.assertEqual(after['planned_slot_index'],5);self.assertEqual([x['planned_slot_index']for x in before['opportunities_snapshot']],list(range(3)))
        events = v['memory_break_events']
        event, = [e for e in events if e['kind'] == 'missed_nominal_source_opportunity'
                  and e['planned_slot_index'] == before['planned_slot_index'] + 1]
        boundary = event['known_at_epoch']
        self.assertEqual(boundary, after['available_epoch'])
        ident = self.identity(q)
        exact=q.assess(ident,before['available_epoch']);self.assertNotEqual(exact['latest_actual_query_index'],3);q.assess(ident,after['available_epoch']+.0001);self.assertEqual(q.assess(ident,before['available_epoch']),exact);self.assertFalse(exact['later_prefix_backfills_this_decision'])
        # A previous pair can publish its own late-prefix recovery during the preceding second.
        earlier = q.breaks_between(ident, boundary - 1, boundary)
        later = q.breaks_between(ident, boundary, boundary + 2)
        self.assertNotIn(event, earlier)
        self.assertIn(event, later)
        self.assertEqual(earlier, [e for e in events if boundary - 1 <= e['known_at_epoch'] < boundary])
        self.assertEqual(later, [e for e in events if boundary <= e['known_at_epoch'] < boundary + 2])
    def test_source_scope_run_and_family_do_not_contaminate_other_streams(self):
        q=self.gap[2].source_quality;ident=self.identity(q);self.assertTrue(q.matches(ident));instant=q.record()['actual_pairs'][-1]['available_epoch']+1
        for changed in(dict(ident,source_family='api'),dict(ident,run_id='foreign-run'),dict(ident,session_source_epoch={**ident['session_source_epoch'],'producer_id':'foreign-source'})):
            self.assertFalse(q.matches(changed));self.assertFalse(q.assess(changed,instant)['applies']);self.assertEqual(q.breaks_between(changed,instant-1,instant),[])
    def test_K_projection_rejects_API_or_mixed_input_and_keeps_unknown_gap_ticks(self):
        p=self.gap[4];gaps=[r for r in p.record()['registered_source_quality_ticks']if not r['source_quality']['eligible']];self.assertTrue(gaps);self.assertTrue(all(r['state']is None and r['missing_is_q0']is False and r['synthetic_feature_created']is False for r in gaps))
        class DeclaredAPI:
            def authorized_record(self):return {'logical_result':{'reservation':{'sources':[{'family':'api'}]}}}
        with self.assertRaisesRegex(ValueError,'API_or_mixed'):runtime.project(DeclaredAPI(),source_qualities=[self.gap[2].source_quality])
    def test_K_public_gap_breaks_before_memory_not_only_human_report(self):
        p=self.gap[4];calls=[]
        def numerical_spy(model,memory,observations,*,public_contexts,variant,allow_software_fixture):
            values=[o.record()for o in observations];calls.append([v['feature_id']for v in values]);return {'rows':[{'feature_id':v['feature_id'],'identity':v['identity'],'entity_key':runtime.original_memory.estimator.observation_key(v),'timing':v['timing'],'reasons':[],'temporal_diagnostics':{},'candidate_state':1,'applicable':True,'final_uncalibrated_distribution':[0.,1.,0.,0.,0.,0.]}for v in values]}
        with patch.object(runtime.original_memory,'variant_sha256',return_value='a'*64),patch.object(runtime.original_memory,'score',side_effect=numerical_spy):out=runtime.score(None,None,p,public_contexts=[{}]*len(p.observations()),variant='elapsed_memory',allow_software_fixture=True)
        self.assertTrue(any(r['K_memory_break_events']for r in out['rows']));self.assertTrue(any(len(c)>1 for c in calls));by_id={o.record()['feature_id']:o.record()for o in p.observations()}
        for c in calls:
            for one,two in zip(c,c[1:]):self.assertEqual(runtime._breaks(by_id[one]['identity'],by_id[one]['timing']['scheduled_decision_epoch'],by_id[two]['timing']['scheduled_decision_epoch'],p.qualities()),[])
        for row in out['rows']:
            if not row['K_source_quality']['eligible']:self.assertFalse(row['applicable']);self.assertIsNone(row['final_uncalibrated_distribution'])

if __name__=='__main__':unittest.main(defaultTest='KBridgeTests')
