import sys
import unittest
from group_check87 import (LAB,CUT,LIMIT,digest,pack,parse,rule,check_groups,schedule_pin,first_hits)
sys.path.insert(0,str(LAB/'tests'))
from test_phase_blind_timing import trial,KEY


class ConditionTests(unittest.TestCase):
    def setUp(self):
        self.args,self.clock = trial()
        self.reg = dict(version='phase-conditions/1',conditions=['nominal','stress'],
                        tasks=[dict(KEY,condition='nominal',binding_verified=True)])
        self.prior = schedule_pin(self.reg)

    def evaluate(self,pin=None):
        data = pack(self.reg)
        times = pack(self.clock)
        return check_groups(*self.args,times,digest(times),data,pin or digest(data),self.prior)

    def test_denominators(self):
        r = self.evaluate()
        self.assertIsNone(r['receiver_counts_met'])
        self.assertFalse(any(r['all_counts_met'].values()))
        scores = r['conditions']['nominal']['models']
        self.assertEqual(scores['ordered']['classes'][0]['status'],'met_counts')
        self.assertEqual(scores['ordered']['classes'][1]['status'],'fail')
        self.assertEqual(scores['background']['missing_receipts'],4)
        self.assertEqual(scores['background']['classes'][0]['status'],'fail')
        self.assertEqual(r['conditions']['stress']['models']['ordered']['classes'][0]['status'],'absent')
        self.clock['mode'] = 'receiver'
        r = self.evaluate()
        self.assertFalse(any(r['receiver_counts_met'].values()))

    def test_unverified_binding_is_never_pass(self):
        self.reg['tasks'][0]['binding_verified'] = False
        c = self.evaluate()['conditions']['nominal']
        self.assertEqual(c['unverified_bindings'],1)
        self.assertEqual(c['models']['ordered']['classes'][0]['status'],'incomplete')

    def test_bound_registration(self):
        with self.assertRaises(ValueError):
            self.evaluate('0'*64)
        self.reg['tasks'][0]['condition'] = 'stress'
        with self.assertRaises(ValueError):
            self.evaluate()
        self.reg['tasks'][0]['condition'] = 'nominal'
        self.reg['tasks'].append(self.reg['tasks'][0])
        with self.assertRaises(ValueError):
            self.evaluate()
        self.reg['tasks'] = []
        with self.assertRaises(ValueError):
            self.evaluate()

    def test_missing_reference_between_cuts(self):
        ref = parse(self.args[4])
        ref['intervals'][0]['start_ns'] = 1
        ref['intervals'].insert(0,dict(start_ns=0,stop_ns=1,phase=None))
        labels = pack(ref)
        self.args[4:] = [labels,digest(labels)]
        row = self.evaluate()['conditions']['nominal']['models']['ordered']
        self.assertEqual(row['unknown_reference_ns'],1)
        self.assertEqual(row['classes'][0]['status'],'incomplete')
        self.assertEqual(row['changes'],1)

    def test_inclusive_and_missing(self):
        self.assertEqual(rule(20,16,16,1,False),'met_counts')
        self.assertEqual(rule(20,15,16,1,False),'clock_uncertain')
        self.assertEqual(rule(20,15,15,1,False),'fail')
        self.assertEqual(rule(19,18,18,1,False),'fail')
        self.assertEqual(rule(0,0,0,0,False),'absent')

    def test_first_after_deadline_and_at_end(self):
        event = self.clock['records'][1]
        event.update(received_ns=500_000_000,error_ns=1)
        def first():
            return self.evaluate()['details']['tasks'][0]['first']['ordered'][0]
        self.assertEqual(first()['status'],'uncertain')
        event.update(received_ns=500_000_001,error_ns=0)
        self.assertEqual(first()['status'],'late')
        self.assertEqual(first()['first_guaranteed_ns'],LIMIT+1)
        event.update(received_ns=4*CUT)
        self.clock['records'].pop(2)
        self.assertEqual(first()['status'],'no_match')

    def test_gap_and_reordered_receipts(self):
        spans = [(0,CUT,0),(CUT,2*CUT,None),(2*CUT,3*CUT,1),(3*CUT,6*CUT,2)]
        hits = first_hits(spans,[0,0,1,2,2,2],[None]*3+[(5*CUT,6*CUT),(5*CUT,5*CUT+4),None])
        self.assertEqual(len(hits),1)
        self.assertEqual(hits[0]['first_guaranteed_ns'],2*CUT+4)
        self.assertEqual(hits[0]['first_possible_ns'],2*CUT)
        self.assertEqual(hits[0]['status'],'late')


if __name__=='__main__':
    unittest.main()
