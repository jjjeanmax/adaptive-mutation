"""Fictional boundary clocks and reconciliation to earlier reporting."""
import unittest
from lag115 import classify,exact,witnesses,read


class Boundaries(unittest.TestCase):
    ref=([0,200,300,400],[3,4,0,3])

    def test_left_limit_and_receipt(self):
        self.assertEqual(classify(self.ref,125,200,200,3),'changed_in_delivery')
        self.assertEqual(classify(self.ref,125,201,220,3),'changed_before_cut')
        self.assertEqual(classify(self.ref,200,201,220,3),'different_already')
        self.assertEqual(classify(self.ref,200,201,220,4),'correct')
        with self.assertRaises(ValueError):
            classify(self.ref,201,201,220,3)

    def test_instant_of_support_not_rounded(self):
        when=exact(0.0000001999)
        self.assertLess(when,200)
        self.assertEqual(classify(self.ref,when,201,220,3),'changed_before_cut')

    def test_only_arrivals_strictly_before_the_boundary(self):
        records=[(199,202,'direct'),(200,204,'auth_or_flow'),
                 (201,205,'agent_direct'),(203,210,'internal')]
        self.assertEqual(witnesses(records,self.ref,205,210),
                         {'cut_auth_or_flow','cut_any','cut_server','receipt_server','receipt_any','receipt_agent_direct',
                          'receipt_direct','receipt_auth_or_flow'})
        self.assertFalse(witnesses(records,self.ref,395,410))
        self.assertFalse(witnesses([(200,210,'agent_direct')],self.ref,205,210))

    def test_reconciles_every_held_case(self):
        for mode,r in read('lag115_result').items():
            roster=read(mode+'115_result')
            edits=roster['comparisons']['confirm']['edits']
            c=r['counts']
            self.assertEqual(r['trace'],roster['trace'])
            self.assertEqual(c['n'],edits['total'])
            for src in ('http','client'):
                self.assertEqual(c[src+'_correct'],edits['held_right'])
                self.assertEqual(sum(c.get(src+'_'+x,0) for x in
                                     ('changed_before_cut','changed_in_delivery','different_already')),
                                 edits['held_wrong'])
            self.assertLessEqual(c.get('wrong_cut_any',0),c.get('wrong_receipt_any',0))
            self.assertLessEqual(c.get('wrong_receipt_any',0),c['wrong'])

    def test_return_without_any_server_record(self):
        x=witnesses([(201,204,'agent_client')],self.ref,205,206)
        self.assertEqual(x,{'cut_any','cut_client','cut_agent_client',
                            'receipt_any','receipt_client','receipt_agent_client'})
        self.assertNotIn('cut_server',x)


if __name__=='__main__':
    unittest.main()
