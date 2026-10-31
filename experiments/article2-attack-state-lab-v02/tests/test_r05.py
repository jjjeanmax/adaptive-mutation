import copy
import dataclasses
import inspect
import json
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import patch
import numpy as np
from design import mutation_fraction, context_grid
from selection import require_partition, selection_score, CachedObservation, observation_fit
from method import Settings, Estimator, windows
from diagnostics import mutation_coverage
from experiment import plan
from testbed import Testbed
from test_r04 import fit_dummy


class DesignR05(unittest.TestCase):
    def test_time_strata_bounds(self):
        for seed in range(20):
            for r in range(9):
                f,k=mutation_fraction(seed,r)
                self.assertGreaterEqual(f,.1+.8*k/3)
                self.assertLessEqual(f,.1+.8*(k+1)/3)
    def test_reproducible_timing(self):
        self.assertEqual(mutation_fraction(5,1),mutation_fraction(5,1))
    def test_no_truth_parameter(self):
        self.assertEqual(list(inspect.signature(mutation_fraction).parameters),['seed','repetition','strata'])
    def test_invalid_strata(self):
        for n in (0,-1,1.5):
            with self.assertRaises(ValueError):mutation_fraction(5,1,n)
    def test_invalid_repetition(self):
        with self.assertRaises(ValueError):mutation_fraction(1,-1)
    def args(self):
        return types.SimpleNamespace(seed=19,train_repeats=3,validation_repeats=3,test_repeats=3,
                                     duration=24.,repeat_episodes=True,episode_rest=.5)
    def test_fixed_plan_before_run(self):
        with patch('testbed.Testbed',side_effect=AssertionError('No acquisition allowed')):
            p=plan(self.args())
        self.assertEqual(len(p),108)
        self.assertEqual(sum(x['mode']=='mutated' for x in p),54)
        for scenario in range(6):
            for split in ['train','validation','test']:
                rows=[x for x in p if x['scenario']==scenario and x['split']==split and x['mode']=='mutated']
                self.assertEqual(sorted(x['mutation_time_stratum'] for x in rows),[0,1,2])
    def test_paired_plan_same_behavior_seed(self):
        p=plan(self.args());families={}
        for r in p:families.setdefault(r['family'],[]).append(r)
        for rows in families.values():
            a,b=rows;self.assertEqual(a['seed'],b['seed'])
            self.assertEqual(a['mutation_seed'],b['mutation_seed'])
            self.assertNotEqual(a['mode'],b['mode'])
            self.assertEqual(a['split'],b['split'])
    def test_grid_sort_unique(self):self.assertEqual(context_grid('4,1,2,1'),[1,2,4])
    def test_invalid_grids(self):
        for x in ('','0','-1','nan','inf','1,'):
            with self.assertRaises(ValueError):context_grid(x)


class SelectionR05(unittest.TestCase):
    def test_test_partition_rejected(self):
        with self.assertRaises(ValueError):require_partition([{'split':'test'}],'validation')
    def test_missing_partition_rejected(self):
        with self.assertRaises(ValueError):require_partition([{}],'validation')
    def test_empty_partition_rejected(self):
        with self.assertRaises(ValueError):require_partition([],'train')
    def test_no_mixed_validation(self):
        with self.assertRaises(ValueError):require_partition([{'split':'train'},{'split':'validation'}],'validation')
    def test_overlap_family_rejected(self):
        with self.assertRaisesRegex(ValueError,'disjoint'):
            observation_fit([{'split':'train','family':'x'}],[{'split':'validation','family':'x'}],.1,Settings(),False)
    def test_equal_condition_weights(self):
        rows={'a':{'macro_f1':.6,'brier':.2,'unknown_fraction':.1},
              'b':{'macro_f1':.3,'brier':.4,'unknown_fraction':.2},
              'c':{'macro_f1':.9,'brier':.6,'unknown_fraction':.3}}
        np.testing.assert_allclose(selection_score(rows),[.6,-.4,-.2])
    def test_cached_logits_exact(self):
        w,y,o,m=fit_dummy();c=CachedObservation(o,w)
        np.testing.assert_array_equal(c.logits(w),o.logits(w))
    def test_weight_rule_invalid(self):
        with self.assertRaises(ValueError):Settings(weight_rule='unknown')
    def test_weight_rules_and_overrides(self):
        w,y,o,m=fit_dummy();row=copy.deepcopy(w[0]);row['d']=2/3;row['mask']=[1,0,1]
        def result(variant,rule):
            s=Settings(weight_rule=rule,lambda_min=.15,lambda_max=.85)
            e=Estimator(o,m['A0_global'],m['AM_context'],m['b0'],s,variant)
            return e.step(row)['lambda']
        self.assertAlmostEqual(result('P1','constant'),.85)
        self.assertAlmostEqual(result('P1','completeness'),.15+.7*2/3)
        self.assertAlmostEqual(result('P1-completeness','constant'),.15+.7*2/3)
        self.assertAlmostEqual(result('P1-fixedlambda','completeness'),.85)
    def test_missing_sources_always_refuse(self):
        w,y,o,m=fit_dummy();row=copy.deepcopy(w[0]);row['d']=0;row['mask']=[0,0,0]
        for policy in ('constant','completeness'):
            out=Estimator(o,m['A0_global'],m['AM_context'],m['b0'],Settings(weight_rule=policy),'P1').step(row)
            self.assertEqual(out['prediction'],-1);self.assertEqual(out['lambda'],0)
    def test_old_settings_load(self):
        s=dataclasses.asdict(Settings());s.pop('weight_rule')
        self.assertEqual(Settings(**s).weight_rule,'completeness')
    def test_context_coverage_audit(self):
        r={'run_id':'x','family':'f','end_s':1.,'events':[],
           'truth':[{'time_s':0.,'state':0},{'time_s':.3,'state':2}],
           'mutations':[{'completed_s':.4,'from':'A','to':'B'}]}
        old=copy.deepcopy(r);out=mutation_coverage([r],.1,Settings(horizon=.4))
        self.assertEqual(out['reference_before_change'],[0,0,1,0,0,0])
        self.assertEqual(out['row_unique_families'][2],1)
        self.assertEqual(r,old)


class RepeatedEpisodesR05(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.bed=Testbed()
    @classmethod
    def tearDownClass(cls):cls.bed.close()
    def test_repeated_episodes(self):
        r=self.bed.run(1,'mutated',22,2.2,'repeat-test',.15,.008,
                       repeat_episodes=True,episode_rest=.08,planned_mutation_s=1.1)
        self.assertGreaterEqual(len(r['episodes']),2)
        self.assertEqual(len(r['mutations']),1)
        self.assertEqual(r['mutations'][0]['planned_s'],1.1)
        self.assertGreaterEqual(r['mutations'][0]['completed_s'],1.1)
        self.assertGreaterEqual(sum(t['state']==1 for t in r['truth']),2)
    def test_S0_remains_control(self):
        r=self.bed.run(0,'mutated',24,1.,'s0-test',.15,.01,
                       repeat_episodes=True,episode_rest=.05,planned_mutation_s=.5)
        self.assertEqual(r['episodes'],[]);self.assertEqual({x['state'] for x in r['truth']},{0})
        self.assertEqual(len(r['mutations']),1)
    def test_invalid_explicit_schedule(self):
        for t in (0,-1,1.,float('inf')):
            with self.assertRaises(ValueError):
                self.bed.run(1,'mutated',2,1.,'bad',planned_mutation_s=t)

if __name__=='__main__':unittest.main()
