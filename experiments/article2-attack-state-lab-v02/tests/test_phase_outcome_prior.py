import unittest

from phase_outcome_prior import OutcomePrior


class PriorTests(unittest.TestCase):
    def test_no_observations(self):
        m = OutcomePrior()
        self.assertEqual(m.predict("a",True),(0,.5,.5,.5,.5))

    def test_missing_recipient(self):
        m = OutcomePrior()
        m.closed("a",True,True)
        p = m.predict("b",True)
        self.assertEqual(p.both,p.kind)
        self.assertEqual(p.recipient,p.overall)

    def test_no_application_across_kinds(self):
        m = OutcomePrior()
        m.closed("a",True,True)
        m.closed("b",True,False)
        p = m.predict("a",False)
        self.assertEqual(p.both,.5)
        self.assertGreater(p.recipient,.5)
        self.assertLess(m.predict("b",True).both,.5)

    def test_consistent_smoothing(self):
        m = OutcomePrior()
        m.closed("a",True,True)
        self.assertAlmostEqual(m.predict("a",True).both, (1+20*(1+20*2/3)/21)/21)

    def test_partial_or_implicit_label(self):
        m = OutcomePrior()
        for bad in (None,1,""):
            with self.assertRaises(ValueError):
                m.closed("a",True,bad)
        with self.assertRaises(ValueError):
            m.predict("a",1)
        with self.assertRaises(ValueError):
            m.predict("",False)
        self.assertEqual(m.predict("a",True).both,.5)
