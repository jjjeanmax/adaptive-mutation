"""Genuine signed SOFTWARE API-G replay/quality; never model accuracy."""
import ast
import copy
import importlib.util
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

B = Path(__file__).resolve().parent
L = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(B), str(L/'deployment/eve-ng-operator'), str(L/'deployment/corporate-services-v4'), str(L/'tests')]
import test_api_development_collection_v4g as fixture
import api_development_collection_v4g as G
import api_source_opportunity_quality_v4g as quality
import api_development_prefix_replay_v4g as prefix
import entity_runtime_v4g as runtime

class APIQualityIntegrationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        fixture.APIGSoftwareTests.setUpClass()
        cls.fixture = fixture.APIGSoftwareTests('runTest'); cls.fixture.setUp()
        cls.addClassCleanup(cls.fixture.doCleanups)
        f = cls.fixture.f
        core = fixture.fixtures.signed.core
        f.fixture.fixture.app = core.make_app(f.fixture.fixture.store, f.fixture.journal,
            f.fixture.fixture.registry, f.fixture.metadata,
            authenticate=lambda name,password: name == 'qa_a' and password == 'fixture-correct',
            clock=lambda:f.timer.perf()-.01)
        request = f.fixture.fixture.request
        cookie = [None]
        def same_entity_request(*args, **kwargs):
            result = request(*args, **{**kwargs, 'cookie':cookie[0]})
            cookie[0] = result.get('cookie', cookie[0]); return result
        f.fixture.fixture.request = same_entity_request
        capture = f.capture
        def repeated_capture(*args):
            index = len(f.calls)
            if index == 3: f.timer.sleep(1.374)
            if index in range(2, 9): f.fixture.fixture.request()
            return capture(*args)
        f.capture = repeated_capture
        cls.outcome = cls.fixture.capture(source_delay=3)
        cls.fixture.complete(cls.outcome)
        cls.recipe = prefix.build_prefix_reservation(cls.outcome.directory,
            verification_pins=cls.fixture.pins, expected_outer_module_sha256=G.MODULE_SHA)
        cls.quality = cls.recipe.source_quality
        cls.replay = cls.recipe.run()
        cls.projected = cls.recipe.project(cls.replay)
    @classmethod
    def tearDownClass(cls):
        fixture.APIGSoftwareTests.tearDownClass()
    def identity(self):
        row = self.quality.record()
        return {**row['run'], 'source_family':'api', 'session_source_epoch':row['source_epoch'],
            'public_entity_id':'software', 'server_session_id':'software', 'target_scope_id':'software'}
    def test_source_capability_and_dense_actual_recipe_preserve_causal_snapshots(self):
        row = self.quality.record()
        self.assertIs(type(self.quality.batch()), fixture.fixtures.api.VerifiedAPIBatchV3)
        self.assertEqual(len(row['actual_prefixes']), 38)
        self.assertEqual(len(self.recipe.provenance['prefixes']), 38)
        self.assertEqual(self.recipe.provenance['planned_source_opportunities'], 40)
        prior = row['actual_prefixes'][3]; recovered = row['actual_prefixes'][4]
        self.assertEqual([x['nominal_slot_index'] for x in prior['opportunities_snapshot']], [0,1,2,3])
        self.assertEqual(recovered['nominal_slot_index'],6)
        skips = [b for b in row['memory_break_events'] if b['kind']=='missed_nominal_API_source_opportunity']
        self.assertEqual([b['planned_slot_index'] for b in skips], [4,5])
        self.assertTrue(all(b['known_at_epoch']==recovered['available_epoch'] for b in skips))
        self.assertFalse(row['formal_capture_authorized'])
        with self.assertRaisesRegex(ValueError,'factory_required'):
            quality.VerifiedAPISourceOpportunityQualityV4g(row, self.quality.batch())
        with self.assertRaises(ValueError):
            runtime.project(self.replay, source_qualities=[row],
                API_full_source_pairs=[(self.quality.batch(),self.recipe.original_API_journal)])
    def test_later_prefix_never_resurrects_past_or_equals_tick(self):
        rows = self.quality.record()['actual_prefixes']; ident = self.identity()
        recovered = rows[4]
        t = recovered['available_epoch']
        before = self.quality.assess(ident,t)
        self.assertNotEqual(before['latest_actual_capture_index'],4)
        after = self.quality.assess(ident,t+.001)
        self.assertEqual(after['latest_actual_capture_index'],4)
        self.assertEqual(before,self.quality.assess(ident,t))
        self.assertTrue(self.quality.breaks_between(ident,t,t+2))
        self.assertFalse(before['later_prefix_backfills_this_decision'])
        unknown = self.quality.assess(ident,rows[3]['available_epoch']-.001)
        self.assertFalse(unknown['eligible'])
    def test_empty_and_gapped_ticks_unknown_no_synthetic_features(self):
        row = self.projected.record()
        self.assertTrue(row['registered_source_quality_ticks'])
        gaps = [r for r in row['registered_source_quality_ticks'] if not r['source_quality']['eligible']]
        self.assertTrue(gaps)
        self.assertTrue(all(r['state'] is None and r['accepted'] is False and
            not r['missing_is_q0'] and not r['synthetic_feature_created'] for r in gaps))
        self.assertEqual(len(self.projected.observations()),len(self.projected._base.observations()))
    def test_API_gap_flushes_before_fusion_and_TRAIN_pairs_preserve_groups(self):
        calls=[]
        def numerical(model,memory,observations,*,public_contexts,variant,allow_software_fixture):
            values=[o.record() for o in observations]; calls.append(values)
            return {'rows':[{'feature_id':v['feature_id'],'identity':v['identity'],
                'entity_key':runtime._ENGINE['original_memory'].estimator.observation_key(v),
                'timing':v['timing'],'reasons':[],'temporal_diagnostics':{},'candidate_state':1,'applicable':True,
                'final_uncalibrated_distribution':[0,1,0,0,0,0]} for v in values]}
        mem=runtime._ENGINE['original_memory']
        with patch.object(mem,'variant_sha256',return_value='a'*64), patch.object(mem,'score',side_effect=numerical):
            result=runtime.score(None,None,self.projected,public_contexts=[{}]*len(self.projected.observations()),
                variant='elapsed_memory',allow_software_fixture=True)
        for call in calls:
            for first,second in zip(call,call[1:]):
                self.assertEqual(runtime._breaks(first['identity'],first['timing']['scheduled_decision_epoch'],
                    second['timing']['scheduled_decision_epoch'],self.projected.qualities()),[])
        self.assertTrue(any(r['source_memory_break_events'] for r in result['rows']))
        self.assertTrue(any(len(call)>1 for call in calls))
        from test_entity_estimator_v4 import CTX
        observations=self.projected.observations()
        annotations=[{'feature_id':o.record()['feature_id'],'partition':'train','state_label':i%6,
            'component_id':'SOFTWARE-same-original-component','public_context':dict(CTX)} for i,o in enumerate(observations)]
        ref=runtime._ENGINE['reference']
        digest=ref.training_digest(observations,annotations)
        kept,labels,selection=runtime.training_selection([self.projected],annotations,expected_original_TRAIN_digest=digest)
        streams,report=runtime.training_memory_streams([self.projected],annotations,expected_original_TRAIN_digest=digest)
        original=mem.streams(kept,labels)
        self.assertGreater(report['public_source_gap_discontinuities'],0)
        self.assertEqual([s['dependence_groups'] for s in streams],[s['dependence_groups'] for s in original])
        self.assertEqual(sum(len(s['samples']) for s in streams),len(kept))
        self.assertFalse(selection['TRAIN_only_normalization_or_support_minima_changed'])
        self.assertFalse(report['optimizer_or_minimum_pair_support_changed'])
        wrong=copy.deepcopy(annotations);wrong[0]['partition']='test'
        with self.assertRaisesRegex(ValueError,'non_TRAIN'):
            runtime.training_selection([self.projected],wrong,expected_original_TRAIN_digest=digest)
        # Pure dispatch check: the same API quality cannot reset another family
        # or source epoch. This helper assertion is not a forged capability.
        native={**self.identity(),'source_family':'native_delegated'}
        self.assertFalse(self.quality.matches(native))
        self.assertEqual(self.quality.breaks_between(native,0,1000),[])

class APIGClockQualityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixture.APIGSoftwareTests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixture.APIGSoftwareTests.tearDownClass()
    def test_RTT_pending_is_not_current_support_and_recovery_break_is_causal(self):
        f=fixture.APIGSoftwareTests('runTest');f.setUp();self.addCleanup(f.doCleanups)
        o=f.capture(slow_queries={4},seconds=2.3);f.complete(o)
        q=quality.verify_source_quality(o.directory,verification_pins=f.pins,expected_outer_module_sha256=G.MODULE_SHA)
        row=q.record(); a=row['actual_prefixes'];ident={**row['run'],'source_family':'api','session_source_epoch':row['source_epoch']}
        self.assertEqual(a[1]['genuine_clock_supported_prefix_count'],1)
        self.assertGreater(a[2]['genuine_clock_supported_prefix_count'],2)
        before=q.assess(ident,a[2]['available_epoch'])
        self.assertEqual(before['latest_observed_planned_slot'],0)
        self.assertTrue(any(b['kind']=='late_original_API_prefix_recovered' and b['known_at_epoch']==a[2]['available_epoch']
                            for b in row['memory_break_events']))
        self.assertFalse(q.record()['live_consumer_delivery_or_admission_latency_measured'])

class APIGNoGapParityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls): fixture.APIGSoftwareTests.setUpClass()
    @classmethod
    def tearDownClass(cls): fixture.APIGSoftwareTests.tearDownClass()
    def test_no_gap_recipe_is_byte_equal_to_original_constructor_on_identical_genuine_inputs(self):
        f=fixture.APIGSoftwareTests('runTest');f.setUp();self.addCleanup(f.doCleanups)
        o=f.capture();f.complete(o)
        new=prefix.build_prefix_reservation(o.directory,verification_pins=f.pins,expected_outer_module_sha256=G.MODULE_SHA)
        inputs=prefix._inputs(o.directory,f.pins,new.source_quality)
        batch,enrollment,files,pairs,attempts,mapping,count,complete=inputs
        self.assertEqual(count,40)
        self.assertTrue(all(a['durable_prefix_available_epoch']==a['finished_reference_epoch'] for a in attempts))
        original_pairs=[({**item,'after_poll':item['after_actual_capture_index']},raw,receipt) for item,raw,receipt in pairs]
        # Explicit SOFTWARE counterfactual recipe composition. The immutable F
        # outer verifier is not asked to bless a G profile, and no F capability
        # is minted. Same original signed bytes go through the same recipe code.
        source=Path(prefix.parent.__file__).read_text(encoding='utf-8')
        node=next(n for n in ast.parse(source).body if isinstance(n,ast.FunctionDef)and n.name=='build_prefix_reservation')
        scope=dict(prefix.parent.__dict__)
        scope['_inputs']=lambda directory,pins:(batch,enrollment,files,original_pairs,attempts,mapping,count,complete)
        exec(compile(ast.get_source_segment(source,node),'<SOFTWARE_identical_genuine_inputs_original_F_recipe>', 'exec'),scope)
        old=scope['build_prefix_reservation'](o.directory,verification_pins=f.pins)
        self.assertEqual(new.reservation_raw,old.reservation_raw)
        self.assertEqual(new.reservation_sha256,old.reservation_sha256)
        self.assertEqual(new.blobs,old.blobs)
        self.assertEqual(new.source_quality.record()['memory_break_events'],[])
        self.assertTrue(all(new.source_quality.assess({**new.source_quality.record()['run'],'source_family':'api',
            'session_source_epoch':new.source_quality.record()['source_epoch']},p['available_epoch']+.001)['eligible']
            for p in new.source_quality.record()['actual_prefixes']))

if __name__=='__main__':unittest.main(verbosity=2)
