import unittest
from unittest.mock import patch

import numpy as np
from phase_region480b import Regions


class TestRegions(unittest.TestCase):
    def setUp(self):
        self.data = np.zeros(32,dtype=np.uint8)
        self.left = self.data[::2]
        self.right = self.data[1::2]
        self.r = Regions(self.left, self.right)

    def test_strides(self):
        for i,view in enumerate((self.left,self.right)):
            for out in (view.view(),view[::-1]):
                for mode in ('blind','bounds'):
                    self.assertEqual(self.r.estimate(out,mode,(1,32)),(3,33))
                for mode in ('cells','exact'):
                    self.assertEqual(self.r.estimate(out,mode,(1,32)),(1<<i,(1,32)[i]))

    def test_full_and_partial(self):
        a,b = self.data[:16], self.data[16:]
        r = Regions(a,b)
        for mode in ('bounds','exact','cells'):
            self.assertEqual(r.owners(a[::-1],mode),1)
            self.assertEqual(r.owners(b,mode),2)
            for x in (a.copy(),a[1:],self.data[2:18]):
                self.assertEqual(r.owners(x,mode),3)
        v=np.zeros(80,dtype=np.uint8)
        r=Regions(v[:16],v[64:])
        self.assertEqual(r.owners(v[4:20],'exact'),3)
        self.assertEqual(r.owners(v[4:20],'cells'),3)

    def test_mixed_view_fails(self):
        for v in (self.left,self.data[:2],self.left[::-1],self.data[4:20]):
            with self.assertRaises(ValueError):
                Regions(self.left,v)
        for v in (None, self.left.tolist(), np.ones(16), self.left[:0],
                  self.left[None,:],self.data.view(np.uint16)):
            with self.assertRaises(ValueError):
                self.r.owners(v,'cells')
        self.left.flags.writeable=False
        with self.assertRaises(ValueError):
            self.r.owners(self.left,'exact')

    def test_all_orders(self):
        for size in (1,2,7,32):
            for stride in (2,3,7):
                x=np.zeros(size*stride,dtype=np.uint8)
                for order in ((0,1),(1,0)):
                    chunks=[x[i::stride] for i in order]
                    r=Regions(*chunks)
                    for i,t in enumerate(chunks):
                        for mode in ('cells','exact'):
                            self.assertEqual(r.estimate(t[::-1],mode,(6,17)),(1<<i,(6,17)[i]))

    def test_bound_and_abstention(self):
        with patch.object(np,'shares_memory',side_effect=np.exceptions.TooHardError):
            self.assertEqual(self.r.owners(self.left,'exact'),3)
            with self.assertRaises(ValueError):
                Regions(self.left,self.right)
        for m in ((True,1), (64,1), (0,1), (1,), (1,2,4)):
            with self.assertRaises(ValueError):
                self.r.estimate(self.left,'cells',m)
        with self.assertRaises(ValueError):
            self.r.owners(self.right,'unknown')
        self.assertEqual(self.r.estimate(self.right.copy(),'cells',(1,1)),(3,1))


if __name__ == '__main__':
    unittest.main()
