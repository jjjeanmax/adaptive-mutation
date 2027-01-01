import unittest

from phase_horizon461b import (Fit, Monitor, features, augmented, conditional_age,
                               decide, contexts, PPM)


def e(k):
    return ((k,),200)


class HorizonTests(unittest.TestCase):
    def test_previous_gap_follows_same_type_not_previous_pair(self):
        items = (e('C'),e('G'),e('C'),e('R'))
        self.assertEqual(conditional_age(items,(3,1,2),1),-1)
        h = (*items,e('C'))
        self.assertEqual(conditional_age(h,(3,1,2,8),1),2)
        self.assertEqual(conditional_age((*items,None),(3,1,2,8),1),-1)
        self.assertEqual(conditional_age((e('C'),None,e('C')),(2,40),1),2)
        with self.assertRaises(ValueError):
            conditional_age(h,(2,3),1)

    def test_erase_before_matching(self):
        h = (e('C'),e('C'),e('G'),e('C'))
        x = list(augmented((h,1,(4,1,1),1)))
        self.assertEqual(len(x),5)
        self.assertEqual(x[0][2],4)
        self.assertEqual(x[2][2],1)
        self.assertEqual(x[-1][2],-1)
        self.assertTrue(set(contexts(x[0])).isdisjoint(contexts(x[-1])))

    def test_scale_and_symmetry(self):
        def sample(factor,lane):
            s = Monitor(drop=True)
            for i,k in enumerate('GCGCGCG'):
                s.feed((4*i+1)*factor,None,k,200)
                s.feed((4*i+2)*factor,lane,None,200)
            with self.assertRaises(ValueError):
                s.view(26*factor)
            return tuple(map(features,s.view(28*factor)))
        self.assertEqual(sample(1,0),sample(16,1)[::-1])
        self.assertIsNone(sample(1,0)[0][0][3])

    def test_joint_does_not_consume_previous_label_at_inference(self):
        view = ((),-1,(),1)
        m = Fit()
        for q in (0,0,0,1):
            m.observe(view,0,q)
        frozen = m.freeze()
        self.assertEqual(frozen(features(view)),(1,3,PPM//4))
        with self.assertRaises(ValueError):
            m.observe(view,1,0)
        self.assertEqual(frozen(features(view)),(1,3,PPM//4))

    def test_risk_only_when_another_destination_remains_possible(self):
        self.assertEqual(decide((0,)*6+(.99,.01,0,0,0,0)),(1,1,PPM))
        self.assertEqual(decide((.96,0,0,0,0,0,0,.02,.02,0,0,0)),(1,7,40000))
        self.assertEqual(decide((.98,0,0,0,0,0,0,.02,0,0,0,0)),(1,3,20000))
        with self.assertRaises(ValueError):
            decide((0,)*12)
        with self.assertRaises(ValueError):
            Fit().observe(((),-1,(),1),0,-1)


if __name__=='__main__':
    unittest.main()
