from collections import Counter
import unittest

import frontier144 as f


class FiniteArchive(unittest.TestCase):
    def test_pins_and_witnesses(self):
        data = f.p.read('frontier144')
        self.assertEqual((data['runs'],data['inputs']),(12,6088))
        for name,value in data['pins'].items():
            path = f.p.m.PUBLIC if name==f.p.m.PUBLIC.name else f.HERE/name
            self.assertEqual(f.digest(path),value)
        limits = dict(full=(15,18), primary=(19,20), aux=(15,19), structure=(19,20))
        self.assertEqual(data['cases'].keys(),limits.keys())
        for mode,group in data['cases'].items():
            self.assertEqual((group['minimum'],group['zero_exclusions']),limits[mode])
            self.assertEqual(set(map(int,group['windows'])),set(f.WINDOWS))
            for w in f.WINDOWS:
                row = group['windows'][str(w)]
                self.assertEqual(row['n'],[4337,760,405,352,157,77])
                self.assertEqual(row['need'],[3470,608,324,282,126,62])
                self.assertEqual(row['cap'],[216,38,20,17,7,3])
                self.assertEqual(min(5*p-4*n for p,n in zip(row['pure'],row['n']))>=0,
                                 w>=group['zero_exclusions'])
                for j,total in enumerate(row['n']):
                    self.assertEqual(row['pure'][j]+sum(c[j] for c in row['mixed']), total)
                    self.assertLessEqual(sum(g[j] for g in row['held_out'].values()),total)
                if w<group['minimum']:
                    self.assertEqual(row['verdict'],'impossible')
                    disallowed = [c[4] for c in row['mixed'] if any(
                        n*20>row['n'][j] for j,n in enumerate(c) if j!=4)]
                    self.assertEqual(row['n'][4]-sum(disallowed),row['upper'][4])
                    self.assertLess(row['upper'][4],126)
                    self.assertIsNone(row['witness'])
                    continue
                self.assertEqual(row['verdict'],'feasible')
                cert = row['witness']
                spare = row['mixed'].copy()
                right = row['pure'].copy()
                excluded = [0]*6
                for c,q in cert['add']:
                    spare.remove(c)
                    for j,n in enumerate(c):
                        (right if j==q else excluded)[j] += n
                self.assertEqual(right,cert['right'])
                self.assertEqual(excluded,cert['excluded'])
                for q,n in enumerate(row['n']):
                    self.assertGreaterEqual(5*right[q],4*n)
                    self.assertLessEqual(20*excluded[q],n)

    def test_same_observations(self):
        old = [(0,'a','GET',400,None,None),(0,'b','POST',200,'auth',True)]
        new = [(7,100,'POST',200,'auth',True)]
        x = f.signature(old,(0,'b','POST'),1,'full')
        self.assertEqual(x,f.signature(new,(7,100,'POST'),1,'full'))
        self.assertNotEqual(x,f.signature(new,(7,101,'POST'),1,'full'))
        self.assertNotEqual(x,f.signature(new,(8,100,'POST'),1,'full'))
        with self.assertRaises(ValueError):
            f.signature(old,(0,'a','GET',200),1,'full')

    def test_holdout_is_whole_run(self):
        # A run containing the same label twice must not predict itself.
        groups = {'a':{0:Counter({2:2}),1:Counter({4:1}),2:Counter({4:1})},
                  'b':{2:Counter({5:3})},
                  'c':{0:Counter({0:1}),1:Counter({0:1})}}
        out = f.crosscheck(groups)
        self.assertEqual(out['unseen'],[0,0,0,0,0,3])
        self.assertEqual(out['right'],[2,0,0,0,0,0])
        self.assertEqual(out['excluded'],[0,0,2,0,0,0])

    def test_no_proof_from_failed_construction(self):
        # Each of two cells is eligible alone for q0. A shared q1
        # budget forbids selecting both. The certificate is inconclusive.
        cells = [[5,1,0,0,0,0],[5,1,0,0,0,0],[0,18,0,0,0,0]]
        cells.extend([[int(i==j) for i in f.Q] for j in range(2,6)])
        out = f.certificate(cells)
        self.assertEqual(out['verdict'],'undecided')
        self.assertIsNone(out['witness'])

    def test_budget_equality(self):
        cells = [[5,1,0,0,0,0],[0,19,0,0,0,0]]
        cells.extend([[int(i==j) for i in f.Q] for j in range(2,6)])
        out = f.certificate(cells)
        self.assertEqual(out['verdict'],'feasible')
        self.assertEqual(out['witness']['excluded'],[0,1,0,0,0,0])
        with self.assertRaises(ValueError):
            f.certificate(cells[:-1])


if __name__=='__main__':
    unittest.main()
