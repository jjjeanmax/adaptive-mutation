"""Fictional precise clocks for the diagnostic, without scenario labels."""
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
from opportunity114 import limits, opportunity, observations, s

MS=1_000_000


def clock(right=700,delay=5):
    ends=[(i*50+delay)*MS for i in range(4,16)]
    return limits(200*MS,300*MS,ends[2],right*MS,ends)


class Opportunity(unittest.TestCase):
    def test_strict_prefix_even_if_arrival_before_reply(self):
        c=opportunity([(250*MS,300*MS)],clock())
        self.assertEqual((c['used'],c['receipt'],c['new_on_grid']),(0,1,1))
        self.assertEqual((c['next1'],c['next2'],c['processed']),(1,1,1))

    def test_phase_end_excludes_inflight(self):
        c=opportunity([(250*MS,300*MS)],clock(345))
        self.assertEqual((c['used'],c['processed'],c['continuous']),(0,0,1))
        self.assertEqual(c['arrival_after_last_cut'],1)

    def test_fractional_phase_end(self):
        c=opportunity([(250*MS,355*MS)],clock(Decimal('355.0000001')))
        self.assertEqual((c['continuous'],c['next1']),(1,0))
        c=opportunity([(250*MS,355*MS)],clock(355))
        self.assertEqual((c['continuous'],c['delivered_late']),(0,1))

    def test_equal_deadline(self):
        edge=200*MS+s.DUE
        c=opportunity([(300*MS,edge)],clock())
        self.assertEqual((c['continuous'],c['processed']),(1,0))
        c=opportunity([(300*MS,edge)],clock(450))
        self.assertEqual((c['continuous'],c['delivered_late']),(0,1))

    def test_complete_by_deadline_not_phase_end(self):
        self.assertEqual(clock(delay=50)['processed'],400*MS)
        self.assertEqual(clock(450,delay=50)['processed'],350*MS)

    def test_limit_two_followups_from_original_request(self):
        ends=[(i*50+5)*MS for i in range(4,16)]
        for used in (200,250,300):
            c=limits(200*MS,used*MS,(used+5)*MS,700*MS,ends)
            self.assertEqual(c['original_window'],300*MS)
            self.assertEqual(c['processed'],400*MS)

    def test_missing_cause(self):
        for entries,cause in [([],'no_occurrence'),([(460*MS,None)],'no_occurrence'),
                              ([(310*MS,None)],'all_dropped'),
                              ([(310*MS,None),(320*MS,460*MS)],'delivered_late')]:
            c=opportunity(entries,clock())
            self.assertEqual((c['continuous'],c[cause]),(0,1))

    def test_new_and_additional_records_are_distinct(self):
        c=opportunity([(250*MS,295*MS),(320*MS,333*MS)],clock())
        self.assertEqual((c['new_on_grid'],c['more_on_grid']),(0,1))

    def test_source_classification_without_transfer_of_roles(self):
        raw=[dict(source=kind,target=target,occurred_s=i/1000,received_s=i/1000)
             for i,(kind,target) in enumerate([('auth',None),('flow',None),('http','peer'),
                                               ('http','service'),('http','service')])]
        rows=observations({'events':raw},raw[:4],[(3*MS,3*MS,'legit'),(4*MS,None,'agent')])
        self.assertNotIn('direct',rows[2][2])
        self.assertIn('peer',rows[2][2])
        self.assertIn('routine_direct',rows[3][2])
        self.assertIn('agent_direct',rows[4][2])
        self.assertIsNone(rows[4][1])
        self.assertNotIn('agent_direct',rows[0][2])

    def test_mismatched_clocks_rejected(self):
        with self.assertRaises(ValueError):
            limits(200*MS,300*MS,305*MS,700*MS,[201*MS,251*MS,309*MS])
        with self.assertRaises(ValueError):
            clock(305)
