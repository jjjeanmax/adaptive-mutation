"""Time boundaries, paired comparisons, and repetition across identical labels."""
from copy import deepcopy
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import switch99 as s


def trace():
    return [[1,6,6,6,6] for _ in range(477)]


def count(log,ts,qs):
    cells = s.blank()
    s.count(cells,log,ts,qs)
    return cells


class Switching(unittest.TestCase):
    def test_start_inclusive_end_exclusive(self):
        log = trace()
        log[0] = log[4] = [1,4,4,4,4]
        for row in count(log,[0,s.PERIOD+1],[4,5]).values():
            c = row['q5']
            self.assertEqual((c['n'],c['wrong'],c['first'],c['first_wrong']),(119,2,1,1))
            self.assertEqual((c['from4'],c['from4_first_wrong']),(119,1))
            self.assertEqual(c['wrong_correct_at_request'],1)
            self.assertEqual(c['wrong_at_request_same_interval'],1)
            self.assertEqual(c['wrong_prev_request_same_interval_same_label'],1)
            self.assertEqual(c['wrong_prev_sample_same_interval_same_label'],0)

    def test_deferred_reply_has_distinct_sample_and_request(self):
        log = trace()
        log[0] = [1,4,4,4,6]
        log[1] = [1,4,4,4,4]
        for start in [s.PERIOD-1,s.PERIOD,s.PERIOD+s.STEP,s.PERIOD+s.STEP+1]:
            c = count(log,[0,start],[4,5])['selective95']['q5']
            self.assertEqual((c['wrong'],c['wrong_deferred']),(1,1))
            self.assertEqual(c['wrong_at_request_same_interval'],int(start<s.PERIOD))
            self.assertEqual(c['wrong_at_sample_same_interval'],int(start<s.PERIOD+s.STEP))
            self.assertEqual(c['wrong_prev_sample_same_label'],1)
            self.assertEqual(c['wrong_prev_sample_same_interval_wrong'],int(start<s.PERIOD))
            self.assertEqual(c['wrong_prev_request_available'],0)

    def test_same_phase_return_is_a_new_interval(self):
        log = trace()
        log[0] = log[4] = [1,4,4,4,4]
        log[3] = [1,4,4,4,4]
        c = count(log,[0,370_000_000,390_000_000],[5,4,5])['selective95']['q5']
        self.assertEqual(c['wrong'],2)
        self.assertEqual(c['from4_wrong'],1)
        for unit in ('request','sample'):
            self.assertEqual(c['wrong_prev_'+unit+'_same_label'],1)
            self.assertEqual(c['wrong_prev_'+unit+'_same_interval_wrong'],0)

    def test_premature_and_new_vs_control(self):
        log = trace()
        log[0] = [1,4,5,4,5]
        log[1] = [1,4,5,5,5]
        rows = count(log,[0,400_000_001],[4,5])
        self.assertEqual(rows['selective95']['q4']['as_5'],0)
        for m in ['selective_volume','selective_constant']:
            c = rows[m]['q4']
            self.assertEqual((c['as_5'],c['as_5_next5_within_period']),(1,1))
            self.assertEqual(c['control_correct_now_wrong'],1)
            self.assertEqual(c['as_5_vs_control_correct'],1)
            self.assertEqual(c['as_5_instant4'],int(m=='selective_constant'))
        other = count(log,[0,230_000_000],[4,5])['selective_volume']['q4']
        self.assertEqual(other['as_5'],1)
        self.assertEqual(other['as_5_vs_control_same_interval'],0)
        no_switch = count(log,[0,s.HORIZON],[4,5])['selective_volume']['q4']
        self.assertEqual((no_switch['as_5'],no_switch['as_5_next5']),(1,0))

    def test_deadline_and_horizon(self):
        log = trace()
        log[0] = [s.DUE-1,5,5,5,6]
        log[1] = [1,5,5,5,5]
        log[-1] = [1,4,4,4,4]
        for extra in (0,1):
            log[1][0] = 1+extra
            c = count(log,[0],[5])['selective_constant']['q5']
            self.assertEqual((c['hit'],c['late'],c['wrong'],c['n']),(1-extra,extra,0,119))

    def test_invalid_inputs(self):
        for bad in ([0,1,1,1,1],[1,1,True,1,1],[1,1,1,1,8]):
            with self.assertRaises(ValueError):
                count(trace()[:-1]+[bad],[0],[5])
        with self.assertRaises(ValueError):
            count(trace(),[0,0],[4,5])

    def test_reject_different_reference_counts(self):
        cells = count(trace(),[0],[5])
        saved = {m:[{} for _ in range(4)]+[
            {'use_'+k:v for k,v in c.items()} for c in row.values()]
                 for m,row in cells.items()}
        ref = {m:dict(use5=119,use5_as4=0,use5_as0=0) for m in cells}
        s.verify(cells,saved,ref)
        for q in (4,5):
            changed = deepcopy(saved)
            changed['selective_volume'][q]['use_first_wrong'] += 1
            with self.assertRaises(ValueError):
                s.verify(cells,changed,ref)


if __name__=='__main__':
    unittest.main()
