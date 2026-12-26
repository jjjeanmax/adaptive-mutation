"""Small independent checks on the consumer, deadline and audit."""
from collections import Counter
import unittest

import live208b as u
import score208b as s


class Use(unittest.TestCase):
    def test_expiry(self):
        self.assertEqual(u.choose(None,2,0),b'??')
        self.assertEqual(u.choose(b'\x02\x01',2,u.LIMIT),b'??')
        self.assertEqual(u.choose(b'\x02\x01',2,u.LIMIT-1),b'\x02\x01')
        with self.assertRaises(ValueError):
            u.choose(b'\x00',1,1)

    def test_buckets(self):
        for n in (1,256):
            masks = bytes([63,1,1,8,1,16,63])
            accum = [[0,0] for _ in range(64)]
            for a,b in ((0,2),(2,5),(5,7)):
                ns = u.apply(accum,masks[a:b],u.result(a,b-a,n))
                self.assertEqual(list(ns),sorted(ns))
            self.assertEqual(s.ledger(masks,n),{str(k):accum[k] for k in set(masks)})

    def test_missed_prediction_and_counterfactual(self):
        windows = [(False,True,True),(True,True,False),(True,True,True)]
        refs = [(None,None,None,q) for q in (0,1,1)]
        rows = s.score([63,2,1],windows,[1,2,1],refs,{1},[(1,0,1,None)])
        self.assertEqual(rows['all'],Counter(n=3,selected=2,issued_correct=2,issued_excluded=1,
                                             correct=1,strict=0,excluded=1,uncertain=1,late_correct=0))
        self.assertEqual(rows['pairs']['correct'],0)
        self.assertEqual(rows['first_q1']['correct'],1)

    def test_check_order_and_ledger(self):
        valid = [0,2,3,4,5,6,0, 3,2,4,5,6,7,1, 1,2,3,4,5,6,1]
        bad = valid[:]
        bad[7] = 5
        with self.assertRaises(ValueError):
            s.reconstruct(bad,0,0)
        masks = {'control':[63],'parallel':[2],'early':[2]}
        record = dict(trace=u.t.coded([valid]),forecast=u.v.m.p.coded([2]),
                      applied={k:u.v.m.p.coded(m) for k,m in masks.items()},
                      ledger={k:s.ledger(m,1) for k,m in masks.items()})
        args = (record,[(0,[(0,None,None)])],0,[2],1)
        s.joined(*args)
        record['ledger']['parallel']['2'][0] = 0
        with self.assertRaises(ValueError):
            s.joined(*args)

    def test_equal_clock_samples(self):
        record = [0,2,3,4,5,6,0, 3,2,4,5,5,7,1, 1,2,3,4,5,6,1]
        masks = {'control':[63],'parallel':[2],'early':[2]}
        row = dict(trace=u.t.coded([record]),forecast=u.v.m.p.coded([2]),
                   applied={k:u.v.m.p.coded(m) for k,m in masks.items()},
                   ledger={k:s.ledger(m,1) for k,m in masks.items()})
        chosen,windows,_ = s.joined(row,[(0,[(0,None,None)])],0,[2],1)
        self.assertEqual(windows['parallel'],[(True,False,False)])
        self.assertEqual(chosen['parallel'],[2])
        self.assertEqual(windows['early'],[(True,True,True)])
