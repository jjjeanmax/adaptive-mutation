from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
import frequency342 as f
import numpy as np


class Checks(unittest.TestCase):
    def test_prefix(self):
        ops=list('GCCOGDRJXH')*5
        a=f.features(ops)
        self.assertEqual(a.shape,(50,64))
        for i in range(len(ops)):
            np.testing.assert_array_equal(a[i],f.features(ops[max(0,i-32):i+1])[-1])
            for j,width in enumerate((4,12,32)):
                past=ops[max(i-width,0):i]
                self.assertEqual(a[i,40+8*j:48+8*j].tolist(),[past.count(u) for u in f.OPS])
            for j in range(1,5):
                lag=a[i,8*j:8*j+8]
                self.assertEqual(lag.tolist(),[int(i>=j and ops[i-j]==u) for u in f.OPS])

    def test_never_uses_replies(self):
        cases=[[(u,None,i) for i,u in enumerate(f.OPS[:6])]]*20
        model=f.fit(cases)
        live=f.Online(model)
        x=list('GCCOGDRJXH')*5
        self.assertEqual([live.issue(op) for op in x],
            f.masks(model.predict_proba(f.features(x))).tolist())
        self.assertEqual(len(live.ops),32)

    def test_reject(self):
        for arg in ('',None,1,'agent'):
            with self.assertRaises(ValueError):
                f.features([arg])
        with self.assertRaises(ValueError):
            f.fit([[('C',200,0)]])

    def test_mask(self):
        a=f.masks([[.95,.05,0,0,0,0],[.9,.05,.05,0,0,0],[1/6]*6])
        self.assertEqual(a.tolist(),[1,7,63])
        for arg in ([0]*6,[0]*5,[np.nan]*6,[2,-1,0,0,0,0]):
            with self.assertRaises(ValueError):
                f.masks([arg])


if __name__=='__main__':
    unittest.main()
