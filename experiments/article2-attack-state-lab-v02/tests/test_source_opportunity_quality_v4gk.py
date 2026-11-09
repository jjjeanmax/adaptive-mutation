"""Genuine signed SOFTWARE union path, no VM, company fit or measured accuracy."""
import copy,importlib.util,sys,unittest
from pathlib import Path
from unittest.mock import patch
B=Path(__file__).resolve().parent
L=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(B),str(L/'deployment/eve-ng-operator'),str(L/'deployment/corporate-services-v4'),str(L/'tests')]
import api_g_quality_fixtures_v4g as gfixture
import test_source_opportunity_quality_v4k as kfixture
import entity_runtime_v4gk as runtime
import entity_runtime_v4g as G

class GenuineUnionTests(gfixture.APIQualityIntegrationTests):
    @classmethod
    def setUpClass(cls):
        print('SOFTWARE genuine API-G gapped fixture setup',flush=True)
        gfixture.APIQualityIntegrationTests.setUpClass()
        cls.addClassCleanup(gfixture.APIQualityIntegrationTests.doClassCleanups)
        cls.addClassCleanup(gfixture.APIQualityIntegrationTests.tearDownClass)
        cls.g=gfixture.APIQualityIntegrationTests
        for name in ('quality','recipe','replay','projected'):
            setattr(cls,name,getattr(cls.g,name))
        print('SOFTWARE genuine native-K no-gap/gapped fixture setup',flush=True)
        kfixture.KBridgeTests.setUpClass()
        cls.addClassCleanup(kfixture.KBridgeTests.tearDownClass)
        cls.k=kfixture.KBridgeTests
        cls.qualities=(cls.g.quality,cls.k.gap[2].source_quality)
        cls.API=runtime.project(cls.g.replay,source_qualities=cls.qualities,
            API_full_source_pairs=[(cls.g.quality.batch(),cls.g.recipe.original_API_journal)])
        cls.native=runtime.project(cls.k.gap[3],source_qualities=cls.qualities)
        print('SOFTWARE both genuine family projections constructed',flush=True)
    @classmethod
    def tearDownClass(cls):
        # The registered class cleanups own both source fixtures exactly once.
        pass
    def test_two_exact_new_tokens_and_separate_scopes_no_K_to_J_alias(self):
        self.assertIs(type(self.qualities[1]),runtime.quality_module().VerifiedSourceOpportunityQualityV4k)
        self.assertIsNot(type(self.qualities[1]),kfixture.quality.original.VerifiedSourceOpportunityQualityV4j)
        self.assertEqual(self.API.record()['kind'],'source_causal_entity_replay_projection_v4gk')
        self.assertEqual(self.native.record()['kind'],'source_causal_entity_replay_projection_v4gk')
        self.assertTrue(self.API.observations());self.assertTrue(self.native.observations())
        for projected,family,qother in ((self.API,'api',self.qualities[1]),(self.native,'native_delegated',self.qualities[0])):
            for o in projected.observations():
                self.assertEqual(o.record()['identity']['source_family'],family)
                self.assertFalse(qother.matches(o.record()['identity']))
            self.assertTrue(all(r['state']is None and not r['missing_is_q0']and not r['synthetic_feature_created']
                for r in projected.record()['registered_source_quality_ticks']))
        with self.assertRaises(ValueError):
            runtime.project(self.g.replay,source_qualities=[q.record()for q in self.qualities],
                API_full_source_pairs=[(self.g.quality.batch(),self.g.recipe.original_API_journal)])
        with self.assertRaisesRegex(ValueError,'API_or_mixed'):
            kfixture.runtime.project(self.g.replay,source_qualities=self.qualities)
    def test_public_API_and_native_gaps_split_only_matching_entity_before_each_control(self):
        memory=runtime.original_memory
        for projected in(self.API,self.native):
            for variant in memory.VARIANTS:
                calls=[]
                def numeric(model,mem,observations,*,public_contexts,variant,allow_software_fixture):
                    values=[o.record()for o in observations];calls.append(values)
                    return {'rows':[{'feature_id':v['feature_id'],'identity':v['identity'],
                        'entity_key':memory.estimator.observation_key(v),'timing':v['timing'],'reasons':[],
                        'temporal_diagnostics':{},'candidate_state':1,'applicable':True,
                        'final_uncalibrated_distribution':[0,1,0,0,0,0]}for v in values]}
                with patch.object(memory,'variant_sha256',return_value='a'*64),patch.object(memory,'score',side_effect=numeric):
                    result=runtime.score(None,None,projected,public_contexts=[{}]*len(projected.observations()),
                        variant=variant,allow_software_fixture=True)
                self.assertTrue(any(r['source_memory_break_events']for r in result['rows']))
                self.assertTrue(any(len(call)>1 for call in calls))
                for call in calls:
                    for first,second in zip(call,call[1:]):
                        self.assertEqual(memory.estimator.observation_key(first),memory.estimator.observation_key(second))
                        self.assertEqual(runtime._ENGINE['_breaks'](first['identity'],first['timing']['scheduled_decision_epoch'],
                            second['timing']['scheduled_decision_epoch'],projected.qualities()),[])
                for row in result['rows']:
                    if not row['source_opportunity_quality']['eligible']:
                        self.assertIsNone(row['final_uncalibrated_distribution']);self.assertIsNone(row['candidate_state'])
                        self.assertFalse(row['applicable'])
    def test_union_TRAIN_selection_and_pairs_preserve_original_groups_and_same_quality(self):
        from test_entity_estimator_v4 import CTX
        projecteds=(self.API,self.native)
        observations=[o for p in projecteds for o in p.observations()]
        annotations=[{'feature_id':o.record()['feature_id'],'partition':'train','state_label':i%6,
            'component_id':'SOFTWARE-original-'+o.record()['identity']['source_family'],
            'public_context':dict(CTX)}for i,o in enumerate(observations)]
        digest=runtime.reference.training_digest(observations,annotations)
        kept,labels,selection=runtime.training_selection(projecteds,annotations,expected_original_TRAIN_digest=digest)
        streams,report=runtime.training_memory_streams(projecteds,annotations,expected_original_TRAIN_digest=digest)
        original=runtime.original_memory.streams(kept,labels)
        self.assertEqual([s['dependence_groups']for s in streams],[s['dependence_groups']for s in original])
        self.assertEqual(sum(len(s['samples'])for s in streams),len(kept))
        bykey={runtime.original_memory.estimator.observation_key(o.record()):o.record()['identity']['source_family']for o in kept}
        broken={bykey[s['stream_id']]for s in streams if any(r['discontinuity']for r in s['samples'])}
        self.assertEqual(broken,{'api','native_delegated'})
        self.assertEqual(report['selected_TRAIN_inventory_sha256'],selection['selected_TRAIN_inventory_sha256'])
        self.assertFalse(report['optimizer_or_minimum_pair_support_changed'])
        bad=copy.deepcopy(annotations);bad[0]['partition']='policy'
        with self.assertRaisesRegex(ValueError,'non_TRAIN'):
            runtime.training_selection(projecteds,bad,expected_original_TRAIN_digest=digest)
    def test_union_new_calibration_lineage_and_no_gap_kernel_boundary_are_explicit(self):
        with patch.object(runtime.original_memory,'variant_sha256',return_value='a'*64):
            self.assertNotEqual(runtime.variant_sha256(None,None,'raw'),G.variant_sha256(None,None,'raw'))
        self.assertFalse(runtime.amendment()['old_J_token_alias_or_JSON_authority'])
        self.assertFalse(runtime.amendment()['formal_capture_authorized'])
        self.assertTrue(runtime.amendment()['TRAIN_only_features_numeric_kernels_and_support_minima_unchanged'])

if __name__=='__main__':unittest.main(verbosity=2)

# Two independent genuine clock/no-gap controls, kept outside the shared gap fixture.
GClockQualityTests=gfixture.APIGClockQualityTests
GNoGapParityTests=gfixture.APIGNoGapParityTests
