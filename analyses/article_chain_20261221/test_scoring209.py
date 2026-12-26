from collections import Counter
import unittest
import score209 as s


class Paired(unittest.TestCase):
    def setUp(self):
        # group 0: baseline, previous observer, prepared observer
        self.row = [1,1,1,1,3,4,5,6,8,0,
                    1,9,10,19,3,4,6,7,9,0,
                    1,3,4,22,3,4,5,6,8,1,1]

    def test_times(self):
        d = s.parse(self.row,0,0)
        self.assertEqual(d['early'][:6],(1,3,2,4,18,22))
        self.assertEqual(d['parallel'][-1],0)
        for i,v in ((21,6),(22,2),(23,3),(18,1),(29,2),(30,2)):
            row = self.row[:]
            row[i] = v
            with self.assertRaises(ValueError):
                s.parse(row,0,0)

    def test_control_and_pairs(self):
        masks = {'control':[63],'parallel':[63],'early':[4]}
        row = dict(forecast=s.v.m.p.coded([4]),trace=s.t.coded([self.row]),
                   ledger={k:s.prior.ledger(m,256) for k,m in masks.items()},
                   applied={k:s.v.m.p.coded(m) for k,m in masks.items()})
        args = row,[(0,[(0,None,None)])],0,[4]
        chosen,w,clock = s.join(*args,1)
        self.assertEqual(chosen,masks)
        self.assertEqual(clock['early','all'][0][-1],-1)
        self.assertEqual(s.compare(chosen,w,[(0,0,0,2)]),
                         Counter({'seen/gained':1,'correct/gained':1,'strict/gained':1}))
        self.assertEqual(s.compare(chosen,w,[(0,0,0,3)])['correct/neither'],1)
        with self.assertRaises(ValueError):
            s.join(*args,0)
        row['applied']['early']=row['applied']['parallel']
        with self.assertRaises(ValueError):
            s.join(*args,1)
