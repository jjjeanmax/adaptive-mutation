"""Boundary checks for response visibility, expiry, delay and truncation."""
from decimal import Decimal
import unittest
from boundaries111 import window
from residual111 import disparity, probe
from transfer111 import delay, timely
from test_visible111 import STEP, DUE, grid


class Checks(unittest.TestCase):
    def test_strictly_later_request_and_strict_end(self):
        rows = grid({5: (0,5), 6: (0,5)})
        self.assertIsNone(delay(rows,5*STEP,6*STEP+1))
        self.assertEqual(delay(rows,5*STEP,6*STEP+2), STEP+1)
        self.assertTrue(timely(DUE))
        self.assertFalse(timely(DUE+1))
        self.assertFalse(timely(None))

    def test_effective_before_horizon(self):
        self.assertIsNone(delay(grid({6:(1,5)}),5*STEP,10*STEP))
        self.assertIsNone(delay(grid({6:(0,5)},lambda k:k*STEP+DUE),5*STEP,20*STEP))

    def test_last_cut_visible_but_no_confirmation(self):
        log = [[0]*3+[6,6]+[0]*18 for _ in range(477)]
        log[2][4] = 5
        ends = [(i+4)*STEP+1 for i in range(477)]
        row = probe(Decimal(5*STEP),Decimal(7*STEP),log,ends,grid())
        self.assertEqual((row['cuts'],row['signal'],row['released'],row['held']),(1,1,0,0))
        self.assertEqual(Decimal(row['first_signal_ns']),STEP+1)

    def test_observation_strictly_before_cut(self):
        events = [dict(occurred_s=.22,received_s=.25),dict(occurred_s=.19,received_s=.23)]
        result = window(events,Decimal(200000000),Decimal(350000000))
        self.assertEqual((result['scheduled'],result['scheduled_with_original']),(2,1))
        self.assertEqual(result['original_records'],1)
        self.assertTrue(result['shorter'])

    def test_lost_correct_due_to_transition(self):
        out = disparity(([0,5*STEP+2],[4,5]), grid({5:(0,4)}))
        self.assertEqual((out['lost'],out['crossed_phase'],out['crossed_deadline']),(1,1,0))
        self.assertEqual((out['exit'],out['exit_correct'],out['enter']),(1,1,0))
