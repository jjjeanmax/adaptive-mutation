import sys
import unittest
from copy import deepcopy
from pathlib import Path

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from workflow_queue_v1.verify import check_issue, quantiles, snapshot


class IssuanceTests(unittest.TestCase):
    def test_strict_receipt_and_source_outage_are_independent_of_call_delay(self):
        samples=[{'received_ns':11,'ok':True},{'received_ns':20,'ok':False}]
        times=[s['received_ns'] for s in samples]
        self.assertEqual(snapshot(samples,times,11),('no_received_sample',None))
        self.assertEqual(snapshot(samples,times,20),(None,9))
        self.assertEqual(snapshot(samples,times,21),('queue_sample_failed',1))
        self.assertEqual(snapshot(samples[:1],times[:1],18_000_012),('stale_sample',18_000_001))

    def test_physical_return_is_distinct_from_prediction_and_original_tick(self):
        codes=('A','B')
        pred={'age_ns':6, 'point':dict.fromkeys(codes,1), 'reason':None,
              'decision_basis':'fresh_queue','measured_probability':dict.fromkeys(codes,.9),'assumed_prevalence':None}
        live={**deepcopy(pred),'tick_id':'t','tick_ns':400,'called_ns':410,'issued_ns':15_000_401,'on_time':False}
        model={'train_prevalence':dict.fromkeys(codes,.1)}
        policy={'thresholds':dict.fromkeys(codes,.8)}
        self.assertEqual(check_issue(pred,live,'t',400,20_000_000,None,6,model,policy),(15_000_001,14_999_991,0.))
        live['on_time']=True
        with self.assertRaises(ValueError):
            check_issue(pred,live,'t',400,20_000_000,None,6,model,policy)
        live['issued_ns']=15_000_400
        self.assertEqual(check_issue(pred,live,'t',400,20_000_000,None,6,model,policy)[0],15_000_000)
        live['point']['B']=0
        with self.assertRaises(ValueError):
            check_issue(pred,live,'t',400,20_000_000,None,6,model,policy)

    def test_quantile_denominator_is_every_issued_tick(self):
        self.assertEqual(quantiles([i*1_000_000 for i in range(1,101)]),
                         {'p50_ms':50,'p95_ms':95,'p99_ms':99,'p100_ms':100})
