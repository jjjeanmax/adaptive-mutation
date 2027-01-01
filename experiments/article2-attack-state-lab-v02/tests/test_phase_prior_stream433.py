import unittest

from phase_prior_stream433 import Mixture


class PriorStream(unittest.TestCase):
    def test_one_step(self):
        m = Mixture((.25,.75), mass=4)
        self.assertEqual(m.observe(((1,0),)), ((1.,0.),))
        self.assertAlmostEqual(m.estimate((.25,.75))[0], 2/5)
        self.assertAlmostEqual(m.estimate((.5,.5))[0], 2/3)
        self.assertAlmostEqual(m.estimate((0,1))[1], 1.)

    def test_simultaneous(self):
        p = (.2,.3,.5)
        rows = ((1,0,0), p, (0,.5,.5))
        a,b = Mixture(p),Mixture(p)
        self.assertEqual(a.observe(rows), rows)
        self.assertEqual(b.observe(rows[::-1]), rows[::-1])
        self.assertEqual(a.estimate(p), b.estimate(p))
        self.assertNotEqual(a.estimate(p), p)

    def test_reject_whole_batch(self):
        p = (.5,.5)
        m = Mixture(p)
        for row in ((True,False), (-.1,1.1),(1.,1.),(float("nan"),1),
                    (float('inf'),0),(.1,.2,.7), [.5,.5]):
            with self.assertRaises(ValueError):
                m.observe(((0.,1.), row))
            self.assertEqual(m.estimate(p),p)
        for batch in ((),[],None):
            with self.assertRaises(ValueError):
                m.observe(batch)

    def test_parameters(self):
        for p in ((0,1), (1,), (1e-14,1-1e-14), (2,-1), [.2,.8]):
            with self.assertRaises(ValueError):
                Mixture(p)
        for n in (False,0,-1,1.2):
            with self.assertRaises(ValueError):
                Mixture((.1,.9), n)

    def test_no_evidence(self):
        p = (.61,.17,.12,.06,.03,.01)
        m = Mixture(p)
        for _ in range(50):
            for x,y in zip(m.observe((p,))[0],p):
                self.assertAlmostEqual(x,y)

    def test_two_scopes_and_omissions(self):
        p = (.25,.25,.125,.125,.125,.125)
        a,b = Mixture(p),Mixture(p)
        for _ in range(32):
            a.observe(((0,0,0,0,0,1),))
            b.estimate((0,0,0,0,0,1))
        self.assertEqual(b.estimate(p),p)
        self.assertAlmostEqual(a.estimate(p)[-1],.5625)
