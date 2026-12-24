from pathlib import Path
import sys
import unittest
from contextlib import ExitStack
sys.path.insert(0,str((Path(__file__).resolve().parent/'../../experiments/article2-attack-state-lab-v02').resolve()))
from phase_invocation import Invocation, InvocationReceiver, Decision, DUE_NS
from calls118 import process, trial


class InvocationTests(unittest.TestCase):
    def setUp(self):
        self.x = Invocation('s','t',1,'r')
        self.y = Invocation('s','t',2,'z')
        self.rx = InvocationReceiver('s','t')
        self.assertTrue(self.rx.estimate(self.x,(0,),2,3))

    def test_owner_required(self):
        self.assertEqual(self.rx.read(4),Decision())
        self.assertEqual(self.rx.read(4,self.x).phases,(0,))

    def test_other_serial_same_key(self):
        self.assertEqual(self.rx.read(4,self.x._replace(serial=2)),Decision())

    def test_missing_open_no_wrong_call(self):
        self.assertEqual(self.rx.read(4,self.y),Decision())
        self.assertTrue(self.rx.estimate(self.y,(0,3),5,7))
        self.assertEqual(self.rx.read(8,self.y).phases,(0,3))

    def test_same_serial_conflict_fail_closed(self):
        self.assertFalse(self.rx.opening(self.x._replace(call='other'),4))
        self.assertFalse(self.rx.estimate(self.x,(3,),4,5))
        self.assertEqual(self.rx.read(6,self.x),Decision())
        self.assertTrue(self.rx.estimate(self.y,(3,),7,8))

    def test_out_of_order(self):
        self.assertTrue(self.rx.opening(self.y,4))
        self.assertFalse(self.rx.opening(self.x,5))
        self.assertFalse(self.rx.estimate(self.x,(5,),6,7))
        self.assertEqual(self.rx.read(9,self.x),Decision())

    def test_mismatched_tasks(self):
        for key in (self.y._replace(task='other'),self.y._replace(session='another')):
            self.assertFalse(self.rx.opening(key,6))
            self.assertFalse(self.rx.estimate(key,(4,),5,6))
            self.assertEqual(self.rx.read(6,key),Decision())
        self.assertEqual(self.rx.read(7,self.x).phases,(0,))

    def test_expiry_does_not_move(self):
        self.assertFalse(self.rx.estimate(self.x,(3,),10,11))
        self.assertEqual(self.rx.read(1+DUE_NS,self.x).phases,(0,))
        self.assertEqual(self.rx.read(2+DUE_NS,self.x),Decision())

    def test_clock(self):
        for t in (True,2,-1,4.0):
            with self.assertRaises(ValueError):
                self.rx.read(t,self.x)
        with self.assertRaises(ValueError):
            self.rx.estimate(self.y,(2,),40,5)

    def test_reject_stale_delivery(self):
        self.assertFalse(self.rx.estimate(self.y,(4,),4,4+DUE_NS))
        self.assertEqual(self.rx.read(5+DUE_NS,self.x),Decision())

    def test_empty_or_malformed(self):
        for phases in ((True,),(),(0,0),(2,1),[3],(6,)):
            rx = InvocationReceiver('s','t')
            self.assertFalse(rx.estimate(self.y,phases,5,6))
            self.assertEqual(rx.read(7,self.y),Decision())

    def test_every_phase_and_subset(self):
        for q in range(6):
            key = self.x._replace(serial=q+3,call='call'+str(q))
            self.assertTrue(self.rx.estimate(key,(q,),4,5))
            self.assertTrue(self.rx.opening(key,5))
            self.assertEqual(self.rx.read(5,key).phases,(q,))

    def test_two_parallel_calls(self):
        with ExitStack() as stack:
            observer=stack.enter_context(process('observe'))
            readers=[stack.enter_context(process('reader')) for _ in range(2)]
            for mode in ('early','late','lost','other'):
                row=trial(readers,observer,0,mode,(0,5,5,3))
                for i,q in enumerate((5,3)):
                    self.assertIsNone(row['reads'][1]['answers'][i][2][0])
                    self.assertEqual(row['reads'][3]['answers'][i][2][1],[q])
