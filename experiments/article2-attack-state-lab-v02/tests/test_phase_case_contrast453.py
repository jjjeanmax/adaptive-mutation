import unittest

from phase_case_contrast453 import PairFit, Contrast, features


class Matching(unittest.TestCase):
    def test_cells(self):
        self.assertEqual(features((5,2,4,2))[4:],(0,1,0,0))
        for invalid in [(0,1,1,0),(2,1,1,2),(4,1,4,0),(3,2,2,True)]:
            with self.assertRaises(ValueError):
                features(invalid)

    def test_matched_only(self):
        fit = PairFit()
        a,b = (5,2,3,2),(5,2,3,0)
        fit.add(1,8,'k',3,5,a,0)
        fit.add(1,7,'k',5,5,b,0)
        fit.add(1,4,'k',2,5,b,1)
        fit.add(1,9,'k',1,5,a,2)
        fit.add(1,2,'k',2,None,a,1)
        fit.add(1,3,'k',1,4,a,1)
        fit.add(2,3,'k',2,5,a,1)
        self.assertEqual(list(fit.pairs()),[(1,features(a),features(b))])
        model,stats = fit.freeze()
        self.assertEqual(stats,(1,1))
        p = (.2,.3,.5)
        self.assertGreater(model.predict(p,a)[0],model.predict(p,b)[0])
        self.assertEqual(model.predict(p,a)[2],.5)
        self.assertEqual(model.predict(p,None),p)

    def test_constant_contrast(self):
        f = PairFit()
        for i in range(2):
            f.add(1,i,'k',2,5,(2,1,1,0),i)
        model,_ = f.freeze()
        p = (.1,.8,.1)
        self.assertEqual(model.predict(p,(2,1,1,1)),p)

    def test_numerical_stability(self):
        for sign in (-1,1):
            model = Contrast((1e6*sign,)*8,(0,)*8)
            self.assertAlmostEqual(sum(model.predict((.3,.5,.2),(1,1,1,1))),1)
