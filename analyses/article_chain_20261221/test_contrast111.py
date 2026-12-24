from decimal import Decimal
import unittest

from contrast111 import evaluate, contrasts, paired, count, check, neighbours, s


class Contrast(unittest.TestCase):
    ref=([0,200,300,500],[0,4,5,0])

    def test_exact_onset_and_end(self):
        self.assertEqual(evaluate(self.ref,300,300,4),((4,'late'),(5,'wrong')))
        self.assertEqual(evaluate(self.ref,301,500,5),((5,'late'),(0,'wrong')))
        self.assertEqual(evaluate(([0,Decimal('300.5')],[4,5]),300,300,4),
                         ((4,'hit'),(4,'hit')))

    def test_no_reentry(self):
        self.assertEqual(evaluate(self.ref,100,550,0),((0,'late'),(0,'hit')))

    def test_deadline_and_horizon(self):
        ref=([0],[5])
        self.assertEqual(evaluate(ref,10,10+s.DUE,5),((5,'hit'),(5,'hit')))
        self.assertEqual(evaluate(ref,10,11+s.DUE,5),((5,'late'),(5,'late')))
        self.assertEqual(evaluate(ref,10,11+s.DUE,6),((5,'unknown'),(5,'unknown')))
        self.assertEqual(evaluate(ref,s.STOP-1,s.STOP,5),((5,'late'),(None,None)))

    def test_wait_then_change_answer(self):
        states=contrasts(self.ref,225,4,(220,325,5,2,5))
        v=paired()
        count(v,states,1)
        check(v)
        self.assertEqual(v['differences']['first_to_delayed']['loss'],1)
        self.assertEqual(v['differences']['delayed_to_rule']['gain'],1)
        self.assertEqual(v['differences']['first_to_rule']['gain'],0)
        self.assertEqual(v['differences']['first_to_rule']['changed_phase'],1)
        self.assertEqual(states[2][0],(4,'wrong'))

    def test_equal_counts_with_different_members(self):
        v=paired()
        for first,code,row in [(225,4,(220,325,5,2,5)),(400,5,(350,525,6,2,6))]:
            count(v,contrasts(self.ref,first,code,row),1,True)
        d=v['differences']['first_to_rule']
        check(v)
        self.assertEqual((d['exit_hit'],d['enter_hit'],d['common']),(1,1,0))
        self.assertEqual((d['gain'],d['loss']),(0,0))

    def test_missing_last_result(self):
        v=paired()
        count(v,contrasts(([0],[5]),s.STOP-2,5,(s.STOP-3,s.STOP,6,1,5)),1)
        check(v)
        self.assertEqual(v['differences']['first_to_delayed']['exit_hit'],1)

    def test_shift_beyond_window_and_shared_delivery(self):
        seq=[(210,315,4,2,4),(220,330,6,2,6),(230,330,6,1,6),(240,330,6,0,6)]
        log=[[0,0,0,4,6]]*3+[[0,0,0,5,5]]
        ev=[dict(occurred_s=310e-9)]
        group,c=neighbours(log,[215,290,315,330],seq,0,self.ref,ev,
                           [(0,0,0)]*3+[(0,0,1)])
        self.assertEqual(group,'transition')
        for field in ('prior_same_code_hit','next_timely_q5_signal','signal_with_new_event',
                      'signal_with_new_in_interval','signal_beyond_three_cuts','signal_overwritten'):
            self.assertEqual(c[field],1)

    def test_prior_slice_before_request_is_only_diagnostic(self):
        seq=[(210,290,6,0,6),(310,315,4,0,4),(320,330,6,0,6)]
        group,c=neighbours([[0,0,0,4,6]]*3,[290,315,330],seq,1,self.ref,[],[(0,0,0)]*3)
        self.assertEqual(group,'stable')
        self.assertEqual((c['prior_before_request'],c['prior_same_code_hit']),(1,0))


if __name__=='__main__':
    unittest.main()
