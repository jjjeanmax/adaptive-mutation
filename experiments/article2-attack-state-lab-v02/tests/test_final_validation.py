import copy
import dataclasses
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import numpy as np
from final_validation import (HERE, MODEL_SHA, METHODS, FinalObserver, find_model, load_models,
                              estimators, protocol, make_plan, replay_all, aligned_live, prepare,
                              verify_freeze, write)
from final_stats import from_confusion, paired_interval
from method import Settings, windows, replay, load_observation
from testbed import Testbed


def dummy_models():
    # Deterministic fixture; deliberately not accepted as the production model.
    from test_r04 import fit_dummy
    _, _, _, model = fit_dummy()
    s = dataclasses.asdict(Settings(horizon=4, lambda_max=.6, theta_u=.35,
                                    confirmations=1, weight_rule='constant'))
    model['P1-reaction_settings'] = s
    return model


class FinalDesign(unittest.TestCase):
    def test_fixed_plan_count(self):
        pp=make_plan(protocol()); self.assertEqual(len(pp),216)
        self.assertEqual(pp,make_plan(protocol()))
    def test_disjoint_profiles_families(self):
        pairs={}
        for r in make_plan(protocol()):
            pairs.setdefault(r['family'],[]).append(r)
            self.assertGreaterEqual(r['seed'],2**40)
            self.assertFalse({'truth','q_true','state'}&set(r))
        self.assertEqual(len(pairs),108)
        self.assertEqual(len({p[0]['seed'] for p in pairs.values()}),108)
        for members in pairs.values():
            self.assertEqual({x['mode'] for x in members},{'static','mutated'})
            self.assertEqual(members[0]['seed'],members[1]['seed'])
    def test_timing_strata_balanced(self):
        pp=make_plan(protocol())
        for name in ('nominal','slower_agent','higher_legit'):
            for q in range(6):
                slots=[r['mutation_stratum'] for r in pp if r['profile']==name and r['scenario']==q and r['mode']=='mutated']
                self.assertEqual([slots.count(j) for j in range(3)],[2,2,2])
    def test_stress_one_factor(self):
        profiles=protocol()['profiles']
        self.assertEqual(profiles[1]['legit_interval'],profiles[0]['legit_interval'])
        self.assertEqual(profiles[2]['action_interval'],profiles[0]['action_interval'])
    def test_smoke_separate(self):
        s=protocol(True);p=protocol()
        self.assertNotEqual(s['seed'],p['seed']);self.assertNotEqual(s['purpose'],p['purpose'])
        self.assertEqual(len(make_plan(s)),12)
    def test_wrong_model_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'models.json';p.write_text('{}')
            with self.assertRaises(ValueError):load_models(p)
    def test_model_finder_explicit_never_falls_back(self):
        with self.assertRaises(ValueError):find_model('/path/that/does/not/exist')
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'evidence.json';write(p,{'a':1})
            with self.assertRaises(FileExistsError):write(p,{'a':2})
            self.assertEqual(json.loads(p.read_text()),{'a':1})


class FrozenInference(unittest.TestCase):
    def test_four_variants_same_thresholds(self):
        engines=estimators(dummy_models());self.assertEqual(tuple(engines),METHODS)
        for e in engines.values():
            self.assertEqual(e.s.theta_u,.35);self.assertEqual(e.s.theta_m,.05)
            self.assertEqual(e.s.confirmations,1);self.assertEqual(e.s.weight_rule,'constant')
        self.assertEqual(engines['P0-matched'].s.lambda_max,.6)
    def test_independent_previous_state_has_no_effect(self):
        engines=estimators(dummy_models());e=engines['B1-reaction-gated']
        row={'index':0,'end_s':.2,'z':[.1]*13,'r':[0.]*5,'mask':[1]*3,'d':1.,'context':0}
        out=e.step(row)
        e2=estimators(dummy_models())['B1-reaction-gated'];e2.b=np.eye(6)[5]
        np.testing.assert_allclose(out['b'],e2.step(row)['b'],atol=1e-12)
        np.testing.assert_allclose(out['b'],out['p_obs'],atol=1e-12)
    def test_original_selected_profile_exact(self):
        model=dummy_models();s=Settings(**model['P1-reaction_settings'])
        rows=[{'index':i,'end_s':.2*(i+1),'z':[i*.1]*13,'r':[0.]*5,'mask':[1]*3,'d':1.,'context':0} for i in range(4)]
        a=np.array(model['A0_global']);b=np.array(model['b0'])
        old=replay(rows,load_observation(model['context']),a,a,b,s,'P1-reaction')
        new=replay_all(rows,model)['P1-reaction']
        for x,y in zip(old,new):
            self.assertEqual(x['prediction'],y['prediction']);np.testing.assert_array_equal(x['b'],y['b'])
    def test_missing_sources_always_unknown(self):
        row={'index':0,'end_s':.2,'z':[0.]*13,'r':[0.]*5,'mask':[0]*3,'d':0.,'context':0}
        self.assertTrue(all(v[0]['prediction']==-1 for v in replay_all([row],dummy_models()).values()))
    def test_no_training_called(self):
        from method import Observation
        model=dummy_models()
        with patch.object(Observation,'fit',side_effect=AssertionError('Forbidden fit')):
            engines=estimators(model)
            self.assertEqual(len(engines),4)


class FinalStatistics(unittest.TestCase):
    def test_confusion_includes_unknown_in_denominator(self):
        c=np.zeros((6,7),int);c[0,0]=2;c[0,6]=1;c[1,0]=1
        m=from_confusion(c)
        self.assertEqual(m['windows'],4);self.assertEqual(m['accuracy'],.5)
        self.assertEqual(m['unknown_fraction'],.25)
        self.assertEqual(m['per_class'][0]['fp'],1);self.assertEqual(m['per_class'][0]['fn'],1)
    def test_reject_negative_confusion(self):
        c=np.zeros((6,7));c[0,0]=-1
        with self.assertRaises(ValueError):from_confusion(c)
    def records(self,n=2):
        result=[]
        for q in range(6):
            c=np.zeros((6,7),int);c[q,q]=2
            for k in range(n):
                for mode in ('static','mutated'):
                    result.append({'scenario':q,'family':f'{q}-{k}','mode':mode,
                        'methods':{'a':{'confusion':c.tolist()},'b':{'confusion':c.tolist()}}})
        return result
    def test_equal_methods_interval_zero(self):
        m=paired_interval(self.records(),'a','b',100)
        self.assertEqual((m['difference'],m['low'],m['high']),(0,0,0))
    def test_one_family_not_interval(self):
        self.assertIsNone(paired_interval(self.records(1),'a','b',100)['low'])
    def test_incomplete_pair_rejected(self):
        with self.assertRaises(ValueError):paired_interval(self.records()[:-1],'a','b',100)


class FinalLive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.bed=Testbed()
    @classmethod
    def tearDownClass(cls):cls.bed.close()
    def test_four_online_variants_equal_replay(self):
        model=dummy_models()
        factory=lambda snap,clock,duration:FinalObserver(snap,clock,duration,model,.2,2)
        r=self.bed.run(3,'mutated',1101,1.6,'final-unit',.2,.02,factory,
                       planned_mutation_s=.6,repeat_episodes=True,legit_interval=.03)
        rows=windows(r,.2,4)
        aligned_live(r,rows,replay_all(rows,model))
        for m in METHODS:
            self.assertTrue(all('decision_replay_s' not in o for o in r['online']['methods'][m]))
            self.assertEqual({o['evaluation_position'] for o in r['online']['methods'][m]},set(range(4)))
    def test_invalid_legitimate_interval(self):
        with self.assertRaises(ValueError):self.bed.run(0,'static',3,1,'bad',legit_interval=0)
    def test_original_default_preserved(self):
        r=self.bed.run(0,'static',3,1,'default',action_interval=.02)
        self.assertEqual(r['timing_plan']['legit_interval_s'],.02)


if __name__=='__main__':unittest.main()
