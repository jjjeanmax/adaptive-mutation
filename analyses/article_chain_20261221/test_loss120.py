from fractions import Fraction
from itertools import product
import unittest

import loss120 as z


def brute(windows,chain):
    """Enumerate both delivery paths separately, including unscored intermediate times."""
    length=1+max(t for w in windows for t,_,_ in w)
    paths=[]
    for path in product((False,True),repeat=length):
        weight=1 if path[0] else 9
        for a,b in zip(path,path[1:]):
            if chain:
                weight*=((44,1),(9,36))[a][b]
            else:
                weight*=1 if b else 9
        paths.append((path,weight))
    poly=[0]*(len(windows)+1)
    for (a,x),(b,y) in product(paths,repeat=2):
        n=sum(any(missing if a[t] or b[t] else full for t,full,missing in w) for w in windows)
        poly[n]+=x*y
    return [Fraction(p,sum(poly)) for p in poly]


class Loss(unittest.TestCase):
    def test_stationary(self):
        for j in range(3):
            mass=sum(z.BURST[k][j]*z.INITIAL[k] for k in range(3))
            self.assertEqual(mass,2025*z.INITIAL[j])

    def test_joint_law(self):
        windows=[[(1,True,False),(2,False,True)],[],[(4,True,False),(5,False,False)]]
        for chain in (False,True):
            poly=z.distribution(windows,chain)
            self.assertEqual([Fraction(p,sum(poly)) for p in poly],brute(windows,chain))

    def test_complete_and_missing(self):
        self.assertEqual(z.distribution([[(7,True,False)]],True),[19,81])
        self.assertEqual(z.distribution([[(7,False,True)]],True),[81,19])
        self.assertEqual(z.distribution([[(7,True,True)]],False),[0,100])
        self.assertEqual(z.distribution([[]],False),[100,0])
        self.assertEqual(z.distribution([],True),[1])

    def test_across_streams(self):
        poly=z.multiply([19,81],[19,81])
        self.assertEqual(poly,[361,3078,6561])
        out=z.summary(poly,2)
        self.assertEqual(out['mean'],'81/50')
        self.assertEqual(out['probability_billionths'],[656100000]*2)
        self.assertEqual(z.bounds(1,3),[333333333,333333334])

    def test_cutoffs(self):
        d=z.z.score.risk.DUE
        start=2*d
        def calls(q):
            return [(start,start+1,0,0,q),(start+1,start+d,0,0,q),
                    (start+d,start+d+1,0,0,q)]
        answers={k:calls(0 if k=='full10' else 3) for k in ('renew','full10','ten','chain')}
        ref=([0,start,4*d],[3,0,2])
        self.assertEqual(z.windows(ref,answers)[0],[[(1,True,False)]])
        self.assertEqual(z.windows(([0,start,start+d],[3,0,2]),answers)[0],[[]])


if __name__=='__main__':
    unittest.main()
