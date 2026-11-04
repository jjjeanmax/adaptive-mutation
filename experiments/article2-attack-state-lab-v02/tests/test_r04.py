import copy
import dataclasses
import json
import math
import tempfile
import time
import types
import unittest
from pathlib import Path
from unittest.mock import patch
import numpy as np
from method import (Observation, Settings, Estimator, load_observation, windows, labels,
                    completeness, fuse, replay)
from diagnostics import stages, transitions
from testbed import Testbed, request
from online import OnlineObserver
from bridge_lab01 import convert
from contracts import state_estimate
from experiment import plan


def fit_dummy():
    rows=[];ys=[]
    for q in range(6):
        for i in range(3):
            z=[0.]*13;z[q]=1+i*.1
            rows.append({'index':len(rows),'end_s':.1*(len(rows)+1),'z':z,'r':[0.]*5,
                         'mask':[1,1,1],'d':1.,'context':0})
            ys.append(q)
    a=np.ones((6,6))/6;initial=np.ones(6)/6
    base=Observation(False).fit(rows,np.array(ys));ctx=Observation(True).fit(rows,np.array(ys))
    setting=dataclasses.asdict(Settings(confirmations=1))
    model={'base':base.export(),'context':ctx.export(),'A0_global':a.tolist(),
           'A0_context':a.tolist(),'AM_context':a.tolist(),'b0':initial.tolist(),
           'b0_context':initial.tolist(),'P0_settings':setting,'P1_settings':setting}
    return rows,ys,base,model


class InferenceR04(unittest.TestCase):
    def test_increasing_windows(self):
        rows,y,o,m=fit_dummy();e=Estimator(o,m['A0_global'],m['AM_context'],m['b0'],Settings())
        e.step(rows[0])
        with self.assertRaises(ValueError): e.step(rows[0])
    def test_saved_parameters_roundtrip(self):
        rows,y,o,m=fit_dummy();oo=load_observation(o.export())
        np.testing.assert_allclose(o.probabilities(rows),oo.probabilities(rows))
    def test_observed_only_normalization(self):
        rows,y,o,m=fit_dummy();aug=copy.deepcopy(rows)
        for r in aug:r['mask']=[0,1,1];r['z'][:8]=[100000]*8
        oo=Observation(False).fit(rows+aug,np.array(y+y))
        np.testing.assert_allclose(o.mean[:8],oo.mean[:8])
        np.testing.assert_allclose(o.scale[:8],oo.scale[:8])
    def test_unobserved_training_group_rejected(self):
        rows,y,o,m=fit_dummy()
        for r in rows:r['mask']=[0,1,1]
        with self.assertRaises(ValueError): Observation(False).fit(rows,np.array(y))
    def test_bad_probability(self):
        with self.assertRaises(ValueError): fuse([float('nan'),0],[1,0],.5)
    def test_bad_weight_nan(self):
        with self.assertRaises(ValueError): completeness([1,0],[float('nan'),1])
    def test_context_matrix_ablation(self):
        rows,y,o,m=fit_dummy();r=copy.deepcopy(rows[0]);r['context']=1
        a=np.eye(6);b=np.ones(6)/6
        for name,expected in [('P1-matrix',1),('P1-reaction',0),('P0',0)]:
            out=replay([r],o,a,a,b,Settings(),name)
            self.assertEqual(out[0]['context_matrix'],expected)
    def test_future_control_receipt(self):
        run={'end_s':1,'events':[],'mutations':[{'completed_s':.1,'received_s':.6,'from':'A','to':'B'}]}
        w=windows(run,.2);self.assertEqual(w[0]['context'],0);self.assertEqual(w[-1]['context'],1)
    def test_observation_end_not_teardown(self):
        w=windows({'end_s':2,'observation_end_s':1,'events':[],'mutations':[]},.2)
        self.assertEqual(len(w),5)
    def test_nan_window(self):
        with self.assertRaises(ValueError): windows({'end_s':1},float('nan'))
    def test_stages_exact_counts(self):
        output=[]
        for ob,fu,pr in [(0,1,1),(1,0,-1),(0,0,0)]:
            output.append({'window':len(output),'observation_prediction':ob,'fusion_prediction':fu,
                'prediction':pr,'p_obs':np.eye(6)[ob].tolist(),'b':np.eye(6)[fu].tolist(),'compute_ms':1})
        d=stages([0,0,0],output)['error_changes']
        self.assertEqual(d,{'fusion_corrected':1,'fusion_introduced':1,
                            'confirmation_corrected':0,'confirmation_introduced':1})
    def test_online_timing_not_replay(self):
        r={'end_s':1,'truth':[{'time_s':0,'state':0},{'time_s':.3,'state':1}]}
        o=[{'end_s':.2,'prediction':0,'decision_online_s':.21},
           {'end_s':.4,'prediction':1,'decision_online_s':.45}]
        d=transitions(r,o,1,'online');self.assertEqual(d['detected'],1)
        self.assertAlmostEqual(d['median_delay_s'],.15)
        with self.assertRaises(ValueError): transitions(r,o,1,'replay')
    def test_censoring_not_a_zero_delay(self):
        r={'end_s':1,'truth':[{'time_s':0,'state':0},{'time_s':.99,'state':1}]}
        o=[{'end_s':.9,'prediction':0,'decision_replay_s':.901}]
        d=transitions(r,o,1);self.assertEqual(d['missed'],1)
        self.assertEqual(d['no_window_opportunity'],1);self.assertEqual(d['right_censored'],1)
        self.assertIsNone(d['median_delay_s'])
    def test_transition_after_horizon_not_scored(self):
        r={'end_s':1.2,'observation_end_s':1,'truth':[{'time_s':0,'state':1},{'time_s':1.1,'state':0}]}
        self.assertEqual(transitions(r,[],1)['truth_transitions'],0)
    def test_contract_unknown(self):
        row={'window':0,'end_s':.2,'decision_online_s':.21,'b':[1/6]*6,'d':0,'prediction':-1}
        v=state_estimate('test',row,'0'*64);self.assertTrue(v['unknown']);self.assertIsNone(v['q_hat'])
    def test_contract_rejects_forged_clock(self):
        r={'window':0,'end_s':.2,'decision_online_s':.1,'b':[1/6]*6,'d':1,'prediction':0}
        with self.assertRaises(ValueError): state_estimate('test',r,'0'*64)
    def test_plan_family_disjoint(self):
        args=types.SimpleNamespace(seed=19,train_repeats=1,validation_repeats=1,test_repeats=1)
        pp=plan(args);self.assertEqual(pp,plan(args));self.assertEqual(len(pp),36)
        families={}
        for p in pp:families.setdefault(p['family'],set()).add(p['split'])
        self.assertTrue(all(len(v)==1 for v in families.values()))


class Bridge(unittest.TestCase):
    def test_no_invented_state_or_receipt_time(self):
        with tempfile.TemporaryDirectory() as folder:
            src=Path(folder)/'source.csv';out=Path(folder)/'events.jsonl'
            src.write_text('ts_start,ts_end,step,attempted_ip,ok,latency_ms,re_resolves,resolved_ip,error\n1,2,0,172.28.100.11,0,1000,1,172.28.100.12,URLError\n')
            self.assertEqual(convert(src,out,'run'),1);row=json.loads(out.read_text())
            self.assertIsNone(row['attack_state']);self.assertIsNone(row['received_by_estimator_at'])
            self.assertFalse(row['training_eligible'])
            self.assertEqual(row['attempted_endpoint'],'172.28.100.11')
            self.assertEqual(row['observed_next_endpoint'],'172.28.100.12')
            with self.assertRaises(FileExistsError):convert(src,out,'run')
    def test_legacy_ip_is_ambiguous(self):
        with tempfile.TemporaryDirectory() as folder:
            src=Path(folder)/'s.csv';out=Path(folder)/'o.jsonl'
            src.write_text('ts,step,ip,ok,latency_ms,re_resolves,error\n1,0,172.28.100.12,0,801,1,URLError\n')
            convert(src,out,'old');row=json.loads(out.read_text())
            self.assertEqual(row['legacy_recorded_ip'],'172.28.100.12')
            self.assertIsNone(row['attempted_endpoint']);self.assertIsNone(row['completed_at'])
    def test_wrong_schema(self):
        with tempfile.TemporaryDirectory() as folder:
            p=Path(folder)/'s.csv';p.write_text('time,value\n1,2\n')
            with self.assertRaises(ValueError):convert(p,Path(folder)/'o','r')


class LiveFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):cls.bed=Testbed()
    @classmethod
    def tearDownClass(cls):cls.bed.close()
    def test_live_matches_replay_and_has_no_truth(self):
        _,_,_,m=fit_dummy()
        factory=lambda snap,clock,duration:OnlineObserver(snap,clock,duration,m,.1)
        r=self.bed.run(2,'mutated',7,1.4,'live-unit',.15,.01,factory)
        w=windows(r,.1,m['P1_settings']['horizon'])
        self.assertEqual(w,r['online']['features'])
        for name,okey,akey,bkey in [('P0','base','A0_global','b0'),('P1','context','A0_context','b0_context')]:
            model=load_observation(m[okey]);settings=Settings(**m[name+'_settings'])
            expected=replay(w,model,np.array(m[akey]),np.array(m['AM_context']),np.array(m[bkey]),settings,name)
            live=r['online']['methods'][name]
            self.assertEqual([o['prediction'] for o in live],[o['prediction'] for o in expected])
            for o in live:
                self.assertNotIn('decision_replay_s',o)
                self.assertGreaterEqual(o['decision_online_s'],o['end_s'])
                self.assertFalse({'truth','actor','scenario'}&set(o))
    def test_phase_duration_and_actual_access(self):
        # This checks completed access gates, not a two-second performance SLA.
        # A short observation horizon legitimately censors a slow HTTP episode.
        r=self.bed.run(5,'static',9,5.,'gating-unit',.17,.008)
        phases=r['truth'];self.assertIn(5,[t['state'] for t in phases],
            msg=json.dumps({'truth':phases,'episodes':r['episodes'],
                            'observation_end_s':r['observation_end_s']}))
        q5=next(t for t in phases if t['state']==5)
        self.assertLess(q5['time_s'],r['observation_end_s'])
        self.assertFalse(r['episodes'][0]['right_censored'])
        self.assertEqual(phases[-1]['reason'],'agent_stopped')
        for a,b in zip(phases,phases[1:]):
            if a['state'] in range(1,6) and b['reason']!='observation_horizon':
                self.assertGreaterEqual(b['time_s']-a['time_s']+1e-5,r['timing_plan']['stage_min_s'][a['state']])
        self.assertTrue(any(e['source']=='auth' and e['success'] for e in r['events']))
        self.assertTrue(any(e['source']=='http' and e.get('target')=='peer'
                            and e.get('path','').startswith('/records/') and e.get('status')==200
                            and q5['time_s']<=e['occurred_s']<=phases[-1]['time_s']
                            for e in r['events']))
    def test_slow_real_http_is_censored_without_inventing_q5(self):
        def slow_request(*args,**kwargs):
            time.sleep(.08)
            return request(*args,**kwargs)
        with patch('testbed.request',side_effect=slow_request):
            r=self.bed.run(5,'static',9,1.,'censored-gating-unit',.17,.008)
        self.assertEqual(r['observation_end_s'],1.)
        self.assertTrue(r['episodes'][0]['right_censored'])
        self.assertEqual(r['truth'][-1]['reason'],'observation_horizon')
        self.assertNotIn(5,[t['state'] for t in r['truth']])
        self.assertTrue(any(e['source']=='http' for e in r['events']))
    def test_worker_error_not_silent(self):
        with patch('testbed.request',side_effect=RuntimeError('injected test failure')):
            with self.assertRaisesRegex(RuntimeError,'Scenario worker failed'):
                self.bed.run(1,'static',3,1.0,'failed-unit',.2,.01)

if __name__=='__main__':unittest.main()
