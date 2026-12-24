"""Hand-checked edge cases. No archives needed."""
import unittest
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import horizon94 as h


def trace():
    return [[1,6,6,6] for _ in range(477)]


class FollowUpTest(unittest.TestCase):
    def test_deadline_inclusive_phase_end_exclusive(self):
        for stop,receipt,hit in [(h.DUE+1,h.DUE,1),(h.DUE,h.DUE,0),
                                 (h.DUE+2,h.DUE+1,0)]:
            c = h.follow(5,2,0,stop,[(receipt,5)])
            self.assertEqual(c['first_received_by_250ms'],hit)
            self.assertEqual(c['never_correct'],1-hit)
            self.assertEqual(c['no_followup'],1-hit)

    def test_correct_then_unknown(self):
        c = h.follow(1,0,0,h.HORIZON,[(h.STEP+1,1),(2*h.STEP+1,6)])
        self.assertEqual(c['first_received_by_50ms'],0)
        self.assertEqual(c['first_received_by_100ms'],1)
        self.assertEqual(c['next_correct'],1)
        self.assertEqual(c['last_singleton_correct'],1)
        self.assertEqual(c['last_correct'],0)
        self.assertEqual(c['last_unknown'],1)
        self.assertEqual(c['switches_away'],1)
        self.assertEqual(c['returns_to_initial_error'],0)

    def test_correct_then_previous_error_then_correction(self):
        c = h.follow(1,4,0,h.HORIZON,[(1,6),(2,1),(3,4),(4,1)])
        self.assertEqual(c['next_correct'],0)
        for key in ('first_singleton_correct','returns_to_initial_error',
                    'switches_away','wrong_after_hit','recovers_after_switch','last_correct'):
            self.assertEqual(c[key],1,key)

    def test_no_credit_when_same_phase_returns(self):
        log = trace()
        log[0][-1] = 4
        log[1][-1] = 5
        c = h.summary(h.per_run(log,[0,h.START+2,h.START+3],[5,4,5])[5])
        self.assertEqual(c['changes_in_error_horizons'],2)
        self.assertEqual(c['error_horizon_cut_by_change'],1)
        self.assertEqual(c['ever_correct'],0)
        self.assertEqual(c['errors'],1)
        self.assertEqual(c['no_followup'],1)

    def test_censored_anchor_stays_in_denominator(self):
        log = trace()
        log[0][-1] = log[-1][-1] = 2
        log[8][-1] = 0
        c = h.summary(h.per_run(log,[0],[0])[0])
        self.assertEqual(c['anchors'],120)
        self.assertEqual(c['unknown'],117)
        self.assertEqual(c['timely'],1)
        self.assertEqual(c['errors'],2)
        self.assertEqual(c['never_correct'],2)
        self.assertEqual(c['only_unknown_followups'],1)
        self.assertEqual(c['error_horizon_cut_by_record'],1)
        self.assertEqual(c['error_already_late'],1)
        self.assertEqual(c['no_followup'],1)

    def test_anchor_is_also_a_followup_without_overwriting_errors(self):
        log = trace()
        log[0][-1] = 2
        log[4][-1] = 0
        c = h.summary(h.per_run(log,[0],[0])[0])
        self.assertEqual(c['errors'],1)
        self.assertEqual(c['timely'],1)
        self.assertEqual(c['first_received_by_200ms'],0)
        self.assertEqual(c['first_received_by_250ms'],1)
        self.assertEqual(c['last_correct'],1)

    def test_queue_delay_not_just_nominal_grid(self):
        log = trace()
        log[0] = [h.DUE,6,6,4]
        log[1][-1] = 0
        c = h.summary(h.per_run(log,[0],[0])[0])
        self.assertEqual(c['error_already_late'],0)
        self.assertEqual(c['no_followup'],1)
        self.assertEqual(c['never_correct'],1)

    def test_truth_at_cut_is_left_limit(self):
        log = trace()
        log[0][-1] = 1
        log[4][-1] = 0
        q0,q1,*_ = h.per_run(log,[0,h.START],[0,1])
        self.assertEqual(q0['errors'],1)
        self.assertEqual(q0['error_already_late'],1)
        self.assertEqual(q0['error_horizon_cut_by_change'],1)
        self.assertEqual(q1['error_first200'],1)
        self.assertEqual(q1['error_repeated_previous'],1)

    def test_bad_trace(self):
        for bad in ([0,1,1,1],[1,1,1,-1],[True,1,1,1],[1,1,1,7],[1,1,1]):
            with self.assertRaises(ValueError):
                h.receipts([bad])


if __name__=='__main__':
    unittest.main()
