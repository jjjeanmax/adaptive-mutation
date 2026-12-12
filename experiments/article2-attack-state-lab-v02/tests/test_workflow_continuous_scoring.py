from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from workflow_continuous_scoring import score_stream


class ContinuousScoringTests(unittest.TestCase):
    def setUp(self):
        codes = ('A','B')
        self.policy = {'train_prevalence':dict.fromkeys(codes,.1), 'codes':{
            c:{'threshold':.5, 'budget_feasible':True} for c in codes}}
        self.rows = []
        self.predictions = {}
        self.sessions = {f'g/{sid}':dict.fromkeys(codes, v) for sid,v in [('p',1),('n',0),('u',1)]}
        for index,(sid,y,answer,fresh) in enumerate([
                ('p',0,1,True), ('p',1,0,False), ('n',0,1,True),
                ('n',0,1,True), ('u',None,1,True), ('u',0,0,True)]):
            tid = str(index)
            self.rows.append({'tick_id':tid, 'component_id':'g','identity':{'parent_server_session_id':sid},
                         'Y':dict.fromkeys(codes,y),'source_eligible':fresh,
                         'source_gaps':[] if fresh else ['stale_sample']})
            self.predictions[tid]={'point':dict.fromkeys(codes,answer),
                 'measured_probability':dict.fromkeys(codes,.9 if answer else .1) if fresh else dict.fromkeys(codes),
                 'assumed_prevalence':None if fresh else dict.fromkeys(codes,.1),
                 'decision_basis':'fresh_w5' if fresh else 'train_prevalence',
                 'policy_budget_feasible':dict.fromkeys(codes,True),'reason':None if fresh else 'stale_sample'}

    def test_exact_errors_with_outage_and_missing_truth(self):
        result = score_stream(self.rows,self.predictions,self.sessions,self.policy)
        m = result['per_code']['A']
        self.assertEqual(result['issued_tick_code_decisions'],12)
        self.assertEqual(result['point_coverage_all_ticks'],1)
        self.assertEqual([m['all_registered_ticks'][k] for k in ('FP','FN','TP','TN','truth_unknown_answer_1')],
                         [3,1,0,1,1])
        self.assertEqual(m['ticks_by_decision_basis']['train_prevalence']['FN'],1)
        # A spurious positive before the task counts for "ever", never for on-task detection.
        self.assertEqual([m['session_ever_present_vs_any_positive'][k] for k in ('FP','FN','TP','TN')],[1,0,2,0])
        self.assertEqual(m['within_session_timing']['missed_all_known_active_ticks'],1)
        self.assertEqual(m['within_session_timing']['positive_only_at_known_inactive_times'],1)
        self.assertEqual(m['within_session_timing']['no_known_active_tick'],1)
        self.assertEqual(m['within_session_timing']['no_verified_hit_but_positive_on_unknown_tick'],1)

    def test_full_result_requires_all_unique_ticks_and_strict_binary_answers(self):
        for bad in [None,True,2]:
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                pred=deepcopy(self.predictions)
                pred['0']['point']['A']=bad
                score_stream(self.rows,pred,self.sessions,self.policy)
        with self.assertRaises(ValueError):
            score_stream(self.rows[1:],self.predictions,self.sessions,self.policy)
        with self.assertRaises(ValueError):
            score_stream(self.rows+self.rows[:1],self.predictions,self.sessions,self.policy)

    def test_no_fabricated_measurement_during_source_failure(self):
        self.predictions['1']['measured_probability']['B']=.1
        with self.assertRaises(ValueError):
            score_stream(self.rows,self.predictions,self.sessions,self.policy)

    def test_session_negative_cannot_disagree_with_positive_tick(self):
        self.sessions['g/p']['B'] = 0
        with self.assertRaises(ValueError):
            score_stream(self.rows,self.predictions,self.sessions,self.policy)
