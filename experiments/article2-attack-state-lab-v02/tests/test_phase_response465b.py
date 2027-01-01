import unittest
from itertools import product
from fractions import Fraction
from phase_response465b import OrderEvidence,phase_proxy


class TestResponse(unittest.TestCase):
    def test_missing(self):
        x=OrderEvidence()
        self.assertEqual(x.observe(None),'unresolved')
        self.assertEqual(x.used,0)
        self.assertEqual(x.observe(False),'unresolved')
        self.assertEqual(x.observe(None),'unresolved')
        self.assertEqual(x.observe(False),'independent')
        self.assertEqual(phase_proxy(x.read()),32)
        with self.assertRaises(ValueError):
            x.observe(0)

    def test_not_absorbing(self):
        x=OrderEvidence()
        for _ in range(6):
            x.observe(True)
        self.assertEqual(x.read(),'follows')
        self.assertEqual(x.observe(False),'unresolved')
        for _ in range(4):
            x.observe(False)
        self.assertEqual(x.read(),'independent')

    def test_anytime_bound(self):
        for p,wrong in ((Fraction(1,2),'follows'),(Fraction(9,10),'independent')):
            total=Fraction(0)
            for path in product([True,False],repeat=8):
                x=OrderEvidence()
                if any(x.observe(first)==wrong for first in path):
                    total+=p**sum(path)*(1-p)**(8-sum(path))
            self.assertLessEqual(total,Fraction(1,20))

    def test_conditional_drift(self):
        for p in (0,.05,.25,.5):
            self.assertLessEqual(p*.9/.5+(1-p)*.1/.5,1+1e-12)
        for p in (.9,.97,1):
            self.assertLessEqual(p*.5/.9+(1-p)*.5/.1,1+1e-12)


if __name__=='__main__':
    unittest.main()
