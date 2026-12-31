import unittest
from phase_case_context404 import Earlier, ContextFit, Alert, other_detectors, width


class OtherDetectors(unittest.TestCase):
    def setUp(self):
        self.a = Alert('C','a',(('Device','impacted'),))

    def test_equal_seconds_and_current_identity(self):
        s = Earlier()
        self.assertEqual(s.before(10, ['a','b','a']), ())
        self.assertEqual(other_detectors(s.before(11, ['c','a']), 'a'), ('b',))
        with self.assertRaises(ValueError):
            s.before(11, ['d'])

    def test_no_current_event_changes_history(self):
        s = Earlier()
        s.before(0, ['d','b'])
        self.assertEqual(s.before(1,['x']), ('b','d'))
        self.assertEqual(s.before(2,['y']), ('b','d','x'))

    def test_lag_and_missing_cohort(self):
        s = Earlier(omit_period=5, lag=2)
        for i in range(4):
            self.assertEqual(s.before(i,[str(i)]), ())
        self.assertEqual(s.before(4,['z']), ('1',))
        s.before(5,['skipped'])
        self.assertEqual(s.before(8,['c']), ('1','2','3','z'))

    def test_multiplicity_survives_partial_eviction(self):
        s = Earlier()
        s.before(0,['unique','repeat'])
        for i in range(1,33):
            self.assertIn('unique', s.before(i,['repeat']))
        self.assertEqual(s.before(33,['x']), ('repeat',))

    def test_width(self):
        self.assertEqual([width(range(x)) for x in range(10)],[0,1,2,2,3,3,3,3,4,4])

    def test_mass_and_fallback(self):
        fit = ContextFit()
        fit.add([(self.a, ('c','d')), (self.a, ('f','g'))], 'TruePositive')
        fit.add([(self.a, ('s','t'))], 'FalsePositive')
        self.assertEqual(sum(sum(row) for row in fit.sources.values()), 2.0)
        m = fit.freeze()
        _,_,b,x = m.predict(self.a, ('e','f'))
        self.assertGreater(x[0], b[0])
        self.assertAlmostEqual(sum(x),1)
        _,_,w,v = m.predict(self.a, ('p','q'))
        self.assertEqual(w, v)
        self.assertEqual(x, m.predict(self.a, ('c','e'))[-1])

    def test_empty_history_and_frozen_copy(self):
        fit = ContextFit()
        fit.add([(self.a,())], 'TruePositive')
        m = fit.freeze()
        old = m.predict(self.a, ())
        fit.add([(self.a,())], 'FalsePositive')
        self.assertEqual(old,m.predict(self.a, ()))
        self.assertEqual(old[2],old[3])

    def test_invalid_prior_not_counted(self):
        fit = ContextFit()
        for value in (('a',),('a','d'),('d','d'),('e','b'),('',),None):
            with self.assertRaises(ValueError):
                fit.add([(self.a, value)], 'TruePositive')
        with self.assertRaises(ValueError):
            fit.freeze()
        with self.assertRaises(ValueError):
            Earlier(lag=-1)
