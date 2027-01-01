import unittest

import numpy as np

from phase_case_calibration444 import features,fit,levels,probabilities,transform
from phase_group_balance441 import Groups


class CalibratorTest(unittest.TestCase):
    def setUp(self):
        self.g = Groups(3)
        self.g.add(4, ('A','X'),0)
        self.g.add(5, ('A','Y'),1)
        self.g.add(6, ('B','W'),2)

    def test_training_equivalent(self):
        t = levels(self.g)
        ref = self.g.freeze(4,20.)
        for k in ((), ('A',), ('A','X'),('C',),('A','Y')):
            np.testing.assert_allclose(features(t,k)[-1],ref.predict(k),atol=1.e-14)

    def test_held_organization_never_contributes(self):
        left = levels(self.g,0)
        self.g.add(8, ('A','X'),2,1.e6)
        self.assertEqual(left,levels(self.g,0))
        self.assertEqual(left['A','X'],left['A',])

    def test_softmax_and_stationarity(self):
        x = transform([features(levels(self.g),k) for k in (('A',),('B',),('C',))])
        y = np.array([[8.,0,0],[0.,6,0],[0.,0,7]])
        for view in (x,x[:,[0,-2,-1]]):
            coef,diag = fit(view,y)
            p = probabilities(view,coef)
            self.assertLess(diag['residual'],1.e-7)
            np.testing.assert_allclose(p.sum(1),[1.,1.,1.])
            np.testing.assert_array_equal(p.argmax(axis=1),[0,1,2])

    def test_reject(self):
        with self.assertRaises(ValueError):
            levels(self.g,True)
        with self.assertRaises(ValueError):
            transform(np.zeros((1,6,3)))
        with self.assertRaises(ValueError):
            fit(np.ones((1,13)),np.zeros((1,3)))
