import unittest

from phase_period459c import Cycle, Learned, erased, period, policy


class PeriodTests(unittest.TestCase):
    def test_alternating_intervals(self):
        for size in range(2,10):
            for x in (0,1):
                g = [1 if (x+i)%2 else 11 for i in range(size)]
                self.assertEqual(period(g),6)
            self.assertEqual(period([.5]*size),.5)
        for g in ([1], [1,0], [1,float('nan')], [1,float('inf')]):
            with self.assertRaises(ValueError):
                period(g)

    def test_incomplete_pairs(self):
        c = Cycle()
        c.add(1,('J',),200)
        c.add(3,('H',),200)
        self.assertEqual(c.view(5)[1],0)
        c.add(4,('J',),200)
        c.add(6,('H',),200)
        self.assertEqual(c.view(9)[1],5)
        with self.assertRaises(ValueError):
            c.view(6)

    def test_missing_slots_do_not_shift_or_rewrite_training(self):
        x = tuple(((k,),200) for k in 'CHJHJR'),3
        views = list(erased(x))
        self.assertEqual(views[0][0],(None,*x[0][1:5],None))
        self.assertEqual(len(set(views)),5)
        m = Learned()
        m.observe(x,4)
        self.assertEqual(m.predict(x)[0],m.predict(x)[1])
        self.assertEqual(m.predict(x)[0][1][4],1)
        for v in views:
            self.assertEqual(m.predict(v)[1][0],16)
        with self.assertRaises(ValueError):
            list(erased(views[0]))

    def test_action_not_a_classification_score(self):
        self.assertEqual(policy((16,(3,1,0,0,4,0))),(True,False))
        self.assertEqual(policy((24,(0,0,0,1,1,0))),(False,True))
