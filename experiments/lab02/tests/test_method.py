import copy
import dataclasses
import math
import tempfile
import unittest
from pathlib import Path
import numpy as np
from scipy.special import softmax
from method import (Settings, Observation, Confirmation, completeness, fuse,
                    windows, labels, transition_fit, replay, metrics, transition_metrics, K)
from testbed import Testbed, request


def event(t=.05,source='http',**kw):
    e={'source':source,'occurred_s':t,'received_s':t+.001,'target':'A','path':'/items',
       'method':'GET','status':200,'bytes':50,'latency_ms':1}
    e.update(kw);return e


def run_fixture():
    return {'end_s':1.0,'events':[event()], 'mutations':[],
            'truth':[{'time_s':0,'state':0},{'time_s':.15,'state':1}]}


class Formulas(unittest.TestCase):
    def test_completeness(self): self.assertAlmostEqual(completeness([1,0,1]),2/3)
    def test_weighted_completeness(self): self.assertAlmostEqual(completeness([1,0],[2,1]),2/3)
    def test_bad_weights(self):
        with self.assertRaises(ValueError): completeness([1,0],[0,0])
    def test_bad_mask(self):
        with self.assertRaises(ValueError): completeness([1,.3])
    def test_log_pool(self):
        p=np.array([.2,.8]);q=np.array([.8,.2])
        np.testing.assert_allclose(fuse(p,q,.5),[.5,.5])
    def test_pool_endpoints(self):
        p=np.array([.2,.8]);q=np.array([.7,.3])
        np.testing.assert_allclose(fuse(p,q,0),p)
        np.testing.assert_allclose(fuse(p,q,1),q)
    def test_pool_zero_stable(self):
        b=fuse(np.array([0,1.]),np.array([1.,0]),.5)
        self.assertTrue(np.isfinite(b).all());self.assertAlmostEqual(b.sum(),1)
    def test_bad_settings(self):
        with self.assertRaises(ValueError): Settings(lambda_min=.9,lambda_max=.1)
    def test_smoothing_and_no_cross_run(self):
        s=Settings();rows=[{'context':0},{'context':0}]
        a,am,b0,fallback=transition_fit([(rows,np.array([0,1])),(rows,np.array([3,4]))],s,False)
        self.assertAlmostEqual(a[0,1],(1+.5)/(1+3))
        self.assertAlmostEqual(a[1,3],1/6) # no fictitious boundary transition
        np.testing.assert_allclose(a.sum(axis=1),1);self.assertAlmostEqual(b0.sum(),1)
    def test_context_fallback(self):
        a,am,_,fallback=transition_fit([([{'context':0}]*2,np.array([0,1]))],Settings(),True)
        np.testing.assert_allclose(a,am);self.assertEqual(fallback,list(range(6)))
    def test_initial_no_truth_at_test(self):
        a,am,b0,_=transition_fit([([{'context':0}],np.array([2]))],Settings(),False)
        self.assertAlmostEqual(b0[2],1.5/4)
    def test_brier_onehot(self):
        o=[{'prediction':2,'b':np.eye(6)[2].tolist(),'compute_ms':1}]
        self.assertEqual(metrics([2],o)['brier'],0)
    def test_refusal_counts_false_negative(self):
        o=[{'prediction':-1,'b':(np.ones(6)/6).tolist(),'compute_ms':1}]
        m=metrics([2],o);self.assertEqual(m['accuracy'],0);self.assertEqual(m['unknown_fraction'],1)


class Windows(unittest.TestCase):
    def test_keep_crossings(self):
        r=run_fixture();w=windows(r,.2)
        self.assertEqual(len(w),5);self.assertEqual(labels(r,w)[0],1)
    def test_keep_empty(self):
        r=run_fixture();r['events']=[]
        w=windows(r,.2);self.assertEqual(len(w),5);self.assertEqual(w[0]['d'],1)
    def test_independent_of_labels(self):
        r=run_fixture();old=windows(r,.2);r['truth']=[];self.assertEqual(old,windows(r,.2))
    def test_no_future_receipt(self):
        r=run_fixture();r['events']=[event(received_s=.25)]
        w=windows(r,.2);self.assertEqual(w[0]['z'][0],0);self.assertEqual(w[1]['z'][0],1)
    def test_delay_before_aggregation(self):
        r=run_fixture();w=windows(r,.2,delay=.2)
        self.assertEqual(w[0]['events'],0);self.assertEqual(w[1]['events'],1)
    def test_source_dropout(self):
        w=windows(run_fixture(),.2,missing=('http',))[0]
        self.assertEqual(w['z'][0],0);self.assertEqual(w['mask'],[0,1,1])
    def test_no_truth_or_routes_in_schema(self):
        w=windows(run_fixture(),.2)[0]
        self.assertFalse(set(w)&{'q_true','state','scenario','actor','path'})
    def test_context_expiration(self):
        r=run_fixture();r['mutations']=[{'completed_s':.1,'from':'A','to':'B'}]
        w=windows(r,.2,horizon=.3)
        self.assertEqual(w[0]['context'],1);self.assertEqual(w[-1]['context'],0)
    def test_future_mutation_hidden(self):
        r=run_fixture();r['mutations']=[{'completed_s':.7,'from':'A','to':'B'}]
        w=windows(r,.2);self.assertEqual(w[0]['context'],0);self.assertEqual(w[0]['r'],[0]*5)
    def test_recovery_future_hidden(self):
        r=run_fixture();r['events']=[event(.4,target='B')];r['mutations']=[{'completed_s':.1,'from':'A','to':'B'}]
        w=windows(r,.2);self.assertEqual(w[0]['r'][3],0);self.assertEqual(w[2]['r'][3],1)
    def test_raw_paths_not_class_id(self):
        r=run_fixture();x=windows(r,.2);r['events'][0]['path']='/arbitrary_renaming'
        self.assertEqual(x,windows(r,.2))


class Decisions(unittest.TestCase):
    def p(self,j):
        x=np.ones(6)*.08;x[j]=.6;return x
    def test_two_confirmations(self):
        g=Confirmation(Settings(confirmations=2,theta_fast=.95))
        self.assertEqual(g.step(self.p(2),1,.2)[0],-1)
        self.assertEqual(g.step(self.p(2),1,.4)[0],2)
    def test_uncertain_resets(self):
        g=Confirmation(Settings(confirmations=2,theta_fast=.95))
        g.step(self.p(2),1,.2);g.step(np.ones(6)/6,1,.4)
        self.assertEqual(g.step(self.p(2),1,.6)[0],-1)
    def test_all_missing_unknown(self):
        g=Confirmation(Settings());self.assertEqual(g.step(np.eye(6)[3],0,.2)[0],-1)
    def test_fast_requires_margin(self):
        g=Confirmation(Settings(theta_m=.95))
        self.assertEqual(g.step(self.p(2),1,.2)[0],-1)
    def test_age_expires_during_pending(self):
        g=Confirmation(Settings(confirmations=4,max_age=.1))
        g.step(np.eye(6)[2],1,.1)
        self.assertEqual(g.step(self.p(3),1,.4)[0],-1)
    def test_transition_before_true_not_credited(self):
        r={'end_s':1,'truth':[{'time_s':0,'state':0},{'time_s':.5,'state':1}]}
        o=[{'prediction':0,'decision_replay_s':.2},{'prediction':1,'decision_replay_s':.4}]
        m=transition_metrics(r,o,1);self.assertEqual(m['missed'],1);self.assertEqual(m['false_transitions'],1)
    def test_transition_exact_pair(self):
        r={'end_s':1,'truth':[{'time_s':0,'state':0},{'time_s':.5,'state':1}]}
        o=[{'prediction':0,'decision_replay_s':.2},{'prediction':1,'decision_replay_s':.7}]
        m=transition_metrics(r,o,1);self.assertEqual(m['detected'],1)
        self.assertAlmostEqual(m['median_delay_replay_s'],.2)


class Authorization(unittest.TestCase):
    @classmethod
    def setUpClass(cls): cls.bed=Testbed()
    @classmethod
    def tearDownClass(cls): cls.bed.close()
    def setUp(self): self.bed.world.begin(1)
    def test_internal_requires_session(self):
        w=self.bed.world
        status,_,_=request(w.url(w.active),'/items')
        self.assertEqual(status,401)
    def test_issued_session_works(self):
        w=self.bed.world;url=w.url(w.active)
        status,b,_=request(url,'/session','POST',{'password':w.password})
        self.assertEqual(status,200)
        self.assertEqual(request(url,'/items',headers={'X-Session':b['session']})[0],200)
    def test_peer_requires_capability(self):
        w=self.bed.world
        self.assertEqual(request(w.url('peer'),'/session','POST',{'capability':'bad'})[0],401)
        self.assertEqual(request(w.url('peer'),'/records/1')[0],401)
    def test_real_peer_request(self):
        w=self.bed.world;url=w.url(w.active)
        _,b,_=request(url,'/session','POST',{'password':w.password});h={'X-Session':b['session']}
        _,ticket,_=request(url,'/handoff','POST',headers=h)
        status,p,_=request(url,'/relay','POST',ticket,h)
        self.assertEqual(status,200)
        self.assertEqual(request(url,'/relay/3',headers={**h,'X-Peer-Session':p['session']})[0],200)
        self.assertTrue(any(e['source']=='flow' for e in w.events))
    def test_inactive_instance_conflict(self):
        w=self.bed.world;old=w.active;w.switch(.1)
        self.assertEqual(request(w.url(old),'/info')[0],409)
    def test_no_actor_or_password_in_events(self):
        w=self.bed.world;request(w.url(w.active),'/session','POST',{'password':w.password})
        import json
        text=json.dumps(w.events)
        self.assertNotIn(w.password,text);self.assertNotIn('actor',text)
    def test_external_target_refused(self):
        with self.assertRaises(ValueError): request('http://example.com')


class Fitting(unittest.TestCase):
    def test_prediction_trace_and_normalization(self):
        rng=np.random.default_rng(3);rows=[];y=[]
        for j in range(6):
            for k in range(6):
                z=rng.normal(0,.1,13);z[j]+=4
                rows.append({'index':len(rows),'z':z.tolist(),'r':[0]*5,'mask':[1]*3,
                             'd':1.,'context':0,'end_s':.1*(len(rows)+1)})
                y.append(j)
        obs=Observation(False).fit(rows,np.array(y));obs.calibrate(rows,np.array(y))
        a0=np.ones((6,6))/6;out=replay(rows,obs,a0,a0,np.ones(6)/6,Settings(),'P0')
        self.assertIn('scores',out[0]);self.assertIn('lambda',out[0])
        for o in out:self.assertAlmostEqual(sum(o['b']),1)
        r=copy.deepcopy(rows[0]);r['d']=0;r['mask']=[0]*3
        o=replay([r],obs,a0,a0,np.ones(6)/6,Settings(),'P0')[0]
        self.assertEqual(o['prediction'],-1);np.testing.assert_allclose(o['b'],o['prior'])
    def test_missing_training_class_rejected(self):
        with self.assertRaises(ValueError): Observation(False).fit([],np.array([]))

if __name__=='__main__': unittest.main()
