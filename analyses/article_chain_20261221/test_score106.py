"""Boundary checks for scoring late agreement and matched ablations."""
import unittest
from unittest.mock import patch
import score106 as score
from audit106 import tally
from lag106 import reasons


class ScoreChecks(unittest.TestCase):
    def test_timer_serialization_and_guards(self):
        rows = [[1, 2, 6, 6, 0, -1]] * 477
        rows[0] = [1, score.STEP+20, 6, 6, 0, -1]
        log, t, elapsed = score.timed(rows)
        self.assertEqual(t[1], score.START+score.STEP+22)
        self.assertEqual(t[2], score.START+2*score.STEP+2)
        self.assertEqual(len(log), len(elapsed))
        for bad in ([2,1], [0,2], [1,True], [False,1]):
            with self.assertRaisesRegex(ValueError, 'timers'):
                score.timed([bad+rows[0][2:]] + rows[1:])
        with self.assertRaisesRegex(ValueError, 'incomplete'):
            score.timed(rows[1:])

    def test_delivery_tie_and_horizon(self):
        h = score.r.HORIZON
        before = [(100,300,6,2,6), (200,300,6,1,6), (h-100,h,6,2,6)]
        after = [(100,300,3,2,3), before[1], (h-100,h,6,2,4)]
        d = score.changes([0,300],[3,4],False,before,after)
        self.assertEqual([d[k] for k in ('changed','superseded','outside','active_correct',
                                       'active_wrong','receipt_wrong','request_late')], [2,1,1,0,0,1,2])

    def test_request_left_limit_receipt_right_limit(self):
        a,b = [(100,110,6,2,6)],[(100,110,3,2,3)]
        d = score.changes([0,100],[0,3],False,a,b)
        self.assertEqual(d['request_wrong'],1)
        self.assertEqual(d['active_q3_at_3'],1)
        self.assertEqual(score.comparison(a,b,[0,100],[0,3])['unknown_to_wrong'],1)
        with self.assertRaisesRegex(ValueError,'different query'):
            score.comparison(a,[(101,110,3,2,3)],[0],[3])

    def test_invalid_refinement(self):
        for a,b in [((100,110,3,2,3),(100,110,5,2,5)),
                    ((100,110,6,1,6),(100,110,3,1,3)),
                    ((100,110,6,2,6),(100,111,3,2,3))]:
            with self.assertRaises(ValueError):
                score.changes([0],[3],False,[a],[b])

    def test_reject_changed_files(self):
        with patch.object(score, 'read',return_value=dict(mode='drop',files={},runs=[])):
            with self.assertRaisesRegex(ValueError,'file commitment'):
                score.checked('drop')

    def test_only_newest_alert_is_held(self):
        h = score.r.HORIZON
        rows = [(100,300,3,2,3),(200,300,0,1,0),(h,h+1,6,0,6)]
        counts = tally(rows,[0],[0],True)
        self.assertEqual([counts[k] for k in ('n','use_n','held','routine_alert','held_alert')],
                         [3,2,1,1,0])
        self.assertEqual(counts['q3_at_q0'],1)
        with self.assertRaisesRegex(ValueError,'invalid routine label'):
            tally(rows,[0,101],[0,3],True)

    def test_mixed_stream_does_not_count_as_routine(self):
        rows = [(100,110,3,2,3),(300,310,0,0,0)]
        counts = tally(rows,[0,110],[0,3],False)
        self.assertEqual([counts[k] for k in ('routine_alert','false_active','q3_at_q0',
                                              'q0_at_q3','held_hit_at_q3','held_q0_at_q3')],
                         [0,1,1,1,1,1])

    def test_change_at_input_boundary_is_not_in_packet(self):
        x = score.STEP+100
        item = (100,x+2,1,1,1)
        for at,period in ((x+2,'processing'),(x,'processing'),(x-1,'waiting')):
            self.assertEqual(reasons([0,at],[1,2],item),
                             (2,'wrong',period,True,period=='processing'))
        self.assertEqual(reasons([0,x+3],[2,1],item),(2,'wrong','unchanged',False,False))
        self.assertEqual(reasons([0,110,x+1],[1,3,2],item),(2,'wrong','both',True,False))

    def test_lag_counts_only_delivered_responses(self):
        with self.assertRaisesRegex(ValueError,'expired'):
            reasons([0],[1],(10,20,6,0,1))
        with self.assertRaisesRegex(ValueError,'time'):
            reasons([0],[1],(10,score.r.HORIZON,6,0,6))
