"""Paired cold history diagnostic, independent of external archives."""
from pathlib import Path
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0,str(Path(__file__).resolve().parent))
import cold97 as a


class Reset(unittest.TestCase):
    def setUp(self):
        self.batches = [(j/20,[dict(received_s=(j-1)/20,occurred_s=(j-2)/20)]) for j in range(4,14)]
        self.key = ('sample','one')
        self.used = []
        self.closed = []

    def step(self,key,t,events):
        self.assertEqual(self.key,key)
        self.used.append((t,events))
        return 2,6

    def test_exact_clock_late_receipt_and_only_one_followup(self):
        selected = a.truncated(self.batches,4,self.key,self.step,self.closed.append)
        self.assertEqual(selected,(1,2))
        self.assertEqual(self.used,[(.2,[])]+self.batches[1:6])
        self.assertEqual(self.used[1][1][0],dict(received_s=.2,occurred_s=.15))
        self.assertEqual(self.closed,[self.key])

    def test_immediate_no_read_of_next_batch(self):
        def step(*args):
            self.step(*args)
            return 0,0
        self.assertEqual(a.truncated(self.batches,8,self.key,step,self.closed.append),(0,0))
        self.assertEqual(self.used,[(j/20,[]) for j in range(4,9)]+self.batches[5:9])
        self.assertEqual(self.closed,[self.key])

    def test_first_anchor_preserves_initial_batch(self):
        self.assertEqual(a.truncated(self.batches,0,self.key,self.step,self.closed.append),(1,2))
        self.assertEqual(self.used,self.batches[:2])

    def test_terminal_uncertainty(self):
        self.assertEqual(a.truncated(self.batches[:-1],8,self.key,self.step,self.closed.append),(1,6))
        self.assertEqual(self.closed,[self.key])

    def test_failure_closes_scope(self):
        def bad(*args):
            raise ValueError('bad input')
        with self.assertRaisesRegex(ValueError,'bad input'):
            a.truncated(self.batches,4,self.key,bad,self.closed.append)
        self.assertEqual(self.closed,[self.key])

    def test_reject_different_full_response(self):
        class State:
            def close(self,key):
                pass
        with patch.object(a,'BUNDLE',(State(),None,None)),patch.object(a,'predict',return_value=(0,0)):
            with self.assertRaisesRegex(ValueError,'full recurrence'):
                a.replay((0,[],[(0,0)]*476+[(0,6)],[]))

    def test_agreement_unknown_must_retry(self):
        self.assertEqual(a.answer([(6,6),(4,6)],0),(1,4))
        self.assertEqual(a.answer([(3,3),(4,6)],0),(0,3))
        self.assertEqual(a.answer([(2,3)],0),(1,6))


def item(uid,label,benign=True):
    return uid,0,benign,[False]*6,[label]*6


class Pairs(unittest.TestCase):
    def test_no_replacement_order_and_plain_runs(self):
        x,y,z = item('x',0),item('y',0,False),item('z',5)
        groups = {1:{0:[y,x],5:[z,z]}}
        self.assertEqual(a.pairings(groups,0,5,True),[(x,z)])
        self.assertEqual(a.pairings(groups,0,5,False),[(x,z),(y,z)])

    def test_labels_only_count_unknown_and_both_directions(self):
        pairs = [(item('a',0),item('b',5)),(item('c',6),item('d',5))]
        out = {'a':{0:((0,0),(0,0))},'b':{0:((0,5),(0,4))},
               'c':{0:((1,6),(0,0))},'d':{0:((1,5),(1,5))}}
        result = a.comparison(pairs,0,5,out)
        self.assertEqual(result['pairs'],2)
        self.assertEqual(result['full']['left_unknown'],1)
        self.assertEqual(result['cold']['right_wrong'],1)
        self.assertEqual(result['only_full'],1)
        self.assertEqual(result['only_cold'],1)
        self.assertEqual(result['same_offsets'],1)
        self.assertEqual(result['both_immediate_full_both'],1)
        self.assertEqual(result['both_immediate_cold_both'],0)
        out['b'][0] = ((0,6),(0,4))
        with self.assertRaisesRegex(ValueError,'different selected'):
            a.comparison(pairs,0,5,out)


if __name__=='__main__':
    unittest.main()
