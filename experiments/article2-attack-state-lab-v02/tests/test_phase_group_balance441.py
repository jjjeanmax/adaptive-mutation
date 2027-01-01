import math
import unittest

from phase_case_profile import Alert, LABELS
from phase_case_balance441 import profile
from phase_case_specificity_fit420 import Fit
from phase_group_balance441 import Groups


class GroupBalanceTest(unittest.TestCase):
    def test_require_group(self):
        for classes in (1, True, 2.5):
            with self.assertRaises(ValueError):
                Groups(classes)
        g = Groups(2)
        with self.assertRaises(ValueError):
            g.freeze(0,1)
        for group,keys,label,w in ((None,(),0,1),(3,(),True,1),(1,(),2,1),
                                    (4,('a',None,'b'),0,2),(4,[],0,1),
                                    (2,(),1,0),(2,(),1,math.inf),(1,(),1,math.nan)):
            with self.assertRaises(ValueError):
                g.add(group,keys,label,w)
        with self.assertRaises(TypeError):
            g.add(2,('a',[]),0)
        self.assertFalse(g.rows)

    def test_numeric(self):
        g = Groups(2)
        g.add(1,(),0,9)
        g.add(2,(),1)
        for k,m in ((math.nan,1),(-1,1),(0,0),(0,math.inf),(False,1)):
            with self.assertRaises(ValueError):
                g.freeze(k,m)
        for k,w in [(0,1),(4,45/13),(math.inf,9)]:
            p = g.freeze(k,20).predict(())
            self.assertAlmostEqual(p[0],(w+1)/(w+3))
            self.assertAlmostEqual(sum(p),1.0)

    def test_new_data_does_not_change_frozen_models(self):
        g = Groups(2)
        g.add(1,('a','x'),0,0.5)
        g.add(1,('a','y'),1,0.5)
        m = g.freeze(0,1)
        g.add(3,('a','y'),0,17)
        self.assertEqual(m.predict(('a','x')),(.75,.25))
        self.assertEqual(m.predict(('a','y')),(.25,.75))
        self.assertEqual(m.predict(('a',None)),(.5,.5))
        self.assertEqual(m.predict(('b','y')),(.5,.5))
        self.assertEqual(m.predict(('a','y','z')),(.25,.75))

    def test_proportions_and_anonymous_renaming(self):
        for a,b in [('z','b'),(3,5)]:
            g = Groups(3)
            g.add(a,('c',),2,3)
            g.add(a,('c',),0,1)
            g.add(b,('c',),1,7)
            m = g.freeze(0,8)
            self.assertEqual(m.predict(()),(.25,.4,.35))
            for x,y in zip(m.predict(('c',)),(.225,.42,.355)):
                self.assertAlmostEqual(x,y)

    def test_guide_equivalence(self):
        old,g = Fit(),Groups(3)
        events = []
        for i in range(90):
            a = Alert('x',str(i%2),(('u','r'+str(i%3)),))
            states = [None,(8,4,5,1),(16,8,7,3),(32,16,2,2)]
            s = states[i%4]
            g.add(i//3,profile(a,s),i%3)
            old.add(((a,s),),LABELS[i%3])
            events.append((a,s))
        m = g.freeze(math.inf,20)
        ref = old.freeze()
        for a,s in events:
            for x,y in zip(m.predict(profile(a,s)),ref.predict(a,s)[2]):
                self.assertAlmostEqual(x,y)
        with self.assertRaises(ValueError):
            profile(a,(1,1,1,0))
