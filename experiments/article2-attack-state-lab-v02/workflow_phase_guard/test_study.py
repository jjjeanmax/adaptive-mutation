import unittest

from .study import ARMS, apply, build, schedule
from .score import paired_endpoint, withdrawal
from workflow_phase_controlled.design import EXPECTED, reference


class EnrollmentTest(unittest.TestCase):
    def test_delivery_is_separate_and_withdrawal_uses_received_time(self):
        row={'session':0,'tick':50,'start':49,'end':90,'phase':'q3','context':['q3'],'full':['q3'],
             'context_arrival':91,'full_arrival':65}
        self.assertEqual(paired_endpoint([row])['paired']['only_full'],1)
        receipts={('a','full',50):(65,{'phases':['q3']}),
                  ('a','full',95):(107,{'phases':['q3','q5']})}
        self.assertEqual(withdrawal(receipts,'a','full',49,90)['withdrawal_delay_ns'],17)
        receipts[('a','full',95)]=(111,{'phases':['q3']})
        self.assertEqual(withdrawal(receipts,'a','full',49,90)['right_censor_followup_ns'],21)

    def test_blinded_candidates_depend_only_on_separate_target_census(self):
        order=schedule()
        self.assertEqual(order.count('shelf'),12)
        self.assertEqual(order.count('sample'),12)
        for resource,code in [('shelf','A'),('sample','B')]:
            phase=reference({'ticket':'exercise','contents':EXPECTED[resource]})
            meta={'token':'mine','other':'other','origin':0,'binding':['entity','sid','epoch','scope','clock']}
            card=['card',{'start':100,'end':1000}]
            snapshot=['snapshot',[2,200,[[code,t,3,['sid','epoch',code,t,3,150+i,i+1]]
                                        for i,t in enumerate(('other','mine'))]]]
            for arm in ARMS:
                guard=build(meta)
                apply(guard,arm,card,110,meta)
                apply(guard,arm,snapshot,210,meta)
                pred=guard.decide(220)
                if arm in ('registered','no_finish','sensor_gap'):
                    self.assertEqual(pred['context_only_phases'],['q3','q5'])
                    self.assertEqual(pred['phases'],[phase])
                if arm=='wrong_link':
                    self.assertEqual(pred['reason'],'work_token_mismatch')
                    self.assertEqual(pred['phases'],[f'q{i}' for i in range(6)])
                apply(guard,arm,['finish',['mine',300]],310,meta)
                after=guard.decide(320)
                self.assertEqual(after['reason']=='task_completed',arm!='no_finish')
