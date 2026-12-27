import unittest

from phase_request_set_refine import ALL, RefinedPhase, refine
from phase_request_order_bands import LENGTH


class Refinement(unittest.TestCase):
    def test_constancy_when_already_decided(self):
        for q in range(6):
            for x in range(1,64):
                for y in range(1,64):
                    self.assertEqual(refine((1<<q,x,y),()),(1<<q,)*3)

    def test_explicit_agreement_only(self):
        self.assertEqual(refine((3,1,1),()),(1,1,3))
        self.assertEqual(refine((3,1,ALL),()),(3,1,3))
        self.assertEqual(refine((3,2,6),{(3,2,6)}),(3,2,2))
        for x in ((3,5,9),(3,1,2),(3,4,4),(3,ALL,ALL)):
            self.assertEqual(refine(x,()),(3,3,3))
        self.assertEqual(refine((1,1,False),()),(ALL,)*3)

    def test_inference_preserves_reference_and_abstention(self):
        def model(q):
            return dict(phase=[[-1]+[1000000*int(q==k) for k in range(6)]],
                        owner=[[-1,500000,500000]],threshold=80,length=LENGTH,
                        cuts=[80]*6,lookup=[63]*7)
        short = model(0)
        short['phase'] = [[-1,500000,500000,0,0,0,0]]
        long = {k:dict(model(4),mode=k) for k in ('ordered','bag')}
        m = RefinedPhase(short,long,[[ALL,16,16]],'supported')
        self.assertEqual(m.infer((),'POST',0,1),(16,ALL))
        self.assertEqual(m.begin(0,'POST',0,1),(16,ALL))
        self.assertEqual(m.begin(0,'POST',0,1),(ALL,ALL))
        self.assertEqual(m.infer(None,'GET',0,1),(ALL,ALL))
        with self.assertRaises(ValueError):
            RefinedPhase(short,long,[[1,16,16]])


if __name__=='__main__':
    unittest.main()
