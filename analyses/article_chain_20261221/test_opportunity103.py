"""Synthetic tests and consistency checks on aggregate opportunity results."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import opportunity103 as p


class DiagnosticTests(unittest.TestCase):
    def test_exact_ranking_including_ties(self):
        self.assertEqual(p.auc([1,2],[0,2,2]),dict(pairs=6,wins=2,ties=2,
                         numerator=6,denominator=12))
        self.assertEqual(p.auc([3],[2])['numerator'],2)
        self.assertEqual(p.auc([2],[3])['numerator'],0)
        with self.assertRaises(ValueError):
            p.auc([], [0])

    def test_threshold_equality_missing_and_pair_selection(self):
        ranks = [(5,(10_000,10_000,2,3)),(4,(-1,500,4,0)),
                 (4,(10_000,100,3,1)),(0,(22_000,3,4,2))]
        report = p.signals(ranks)
        self.assertEqual((report['errors'],report['correct']),(1,2))
        x = report['request_p5']
        self.assertEqual((x['errors_flagged'],x['correct_flagged']),(1,1))
        self.assertEqual((x['numerator'],x['denominator']),(3,4))
        self.assertEqual(x['available_only']['denominator'],2)
        self.assertEqual(x['missing_correct'],1)

    def test_event_prefix_half_open_and_out_of_order_occurrence(self):
        events = [dict(received_s=.12,occurred_s=.10),dict(received_s=.20,occurred_s=.17),
                  dict(received_s=.22,occurred_s=.02)]
        a,b = p.prefixes(events,[.2,.25])
        self.assertEqual(a,(100_000_000,80,1))
        self.assertEqual(b,(170_000_000,30,3))
        self.assertFalse(p.present_at_return(events,1,170_000_000,200_000_000))
        self.assertTrue(p.present_at_return(events,1,170_000_000,200_000_001))

    def test_opportunity_not_inferred_from_receipt_time_alone(self):
        self.assertEqual(p.availability(30,20,30,12,25),'starts_after_prefix')
        self.assertEqual(p.availability(29,20,30,12,25),'no_event')
        self.assertEqual(p.availability(25,20,30,12,25),'during_wait')
        self.assertEqual(p.availability(12,20,30,12,25),'by_request')

    def test_before_and_after_change_are_distinct(self):
        self.assertEqual(p.outcomes([0,20],[4,5],20,21,4),('late','use_wrong',5,20))
        self.assertEqual(p.outcomes([0,20],[4,5],19,20,5),('wrong','use_hit',5,20))
        self.assertEqual(p.outcomes([0,20],[4,5],20,20,6),('unknown','use_unknown',5,20))
        self.assertEqual(p.outcomes([0],[5],p.HORIZON-1,p.HORIZON,5),('late',None,None,None))

    def test_delivery_deadline_and_wrong_priority(self):
        at = p.LIMIT+1
        self.assertEqual(p.outcomes([0],[5],1,at,5)[:2],('hit','use_hit'))
        self.assertEqual(p.outcomes([0],[5],1,at+1,5)[:2],('late','use_late'))
        self.assertEqual(p.outcomes([0],[5],1,at+1,4)[:2],('wrong','use_wrong'))

    def test_reference_totals_and_exact_auc(self):
        d = p.read('opportunity103_result')
        total = d['pooled_repeated']
        first = d['by_offset_ms']['0']
        self.assertEqual((first['counts']['q5_as_4'],total['counts']['q5_as_4']),(63,251))
        for key,value in total['counts'].items():
            self.assertEqual(value,sum(x['counts'].get(key,0) for x in d['by_offset_ms'].values()))
        self.assertEqual(total['counts']['q5_use_wrong'],305)
        self.assertEqual([total['counts']['as4_'+k] for k in p.AVAILABILITY],[12,157,74,8])
        x = total['q4_answers']['last_p5']
        self.assertEqual((x['numerator'],x['denominator']),(14_103_054,14_984_700))
        self.assertEqual((x['errors_flagged'],x['correct_flagged']),(146,1569))


if __name__=='__main__':
    unittest.main()
