import unittest

from phase_joint449 import Joint, Consecutive, MODES, START, TAIL, features
from phase_lane_target448 import Trace


class TestPair(unittest.TestCase):
    def test_completed_neighbor_only(self):
        t = Trace()
        t.issue('C')
        t.registered(200)
        t.returned(0,200)
        pair = t.issue("O")
        self.assertEqual(features(pair,0),pair[0]+TAIL)
        self.assertEqual(features(pair,1),pair[1]+pair[0][START:])
        self.assertNotEqual(features(pair,1)[-len(TAIL):],TAIL)
        for j in (0,1):
            self.assertEqual(features(pair,j),features(pair[::-1],1-j))
        self.assertIsNone(features((None,pair[0]),0))
        self.assertEqual(features((None,pair[0]),1),pair[0]+TAIL)
        with self.assertRaises(ValueError):
            features(((),()),1)

    def test_both_orders(self):
        c = Consecutive()
        first = ((1,4),)*len(MODES)
        second = ((2,4),)*len(MODES)
        saved = c.issue(first)
        self.assertEqual(c.issue(second),((2,4),)+((3,4),)*(len(MODES)-1))
        self.assertEqual(saved,first)
        with self.assertRaises(ValueError):
            c.issue(first)
        c.returned()
        self.assertEqual(c.issue(second),second)

    def test_invalid_pair(self):
        c = Consecutive()
        for bad in ((-1,4),(1,64),(0,0),(2,),("3",1)):
            with self.assertRaises(ValueError):
                c.issue((bad,)*len(MODES))
        c.issue(((0,2),)*len(MODES))
        with self.assertRaises(ValueError):
            c.issue(((1,2),)*len(MODES))

    def test_point_keeps_views_separate(self):
        t = Trace()
        t.issue("D")
        t.registered(200)
        t.returned(0,200)
        a,b = t.issue("C")
        full,reverse,blind = (a,b),(b,a),(b,b)
        m = Joint.__new__(Joint)
        m.table = {features(v,i):(n,)*7 for v,n in [(full,1),(blind,8)] for i in [0,1]}
        m.table[features(full,1)] = (2,)*7
        out = m.point((full,reverse,blind))
        self.assertEqual(out, ((1,2),)*8+((2,1),(8,8)))
        self.assertEqual(m.point((full,reverse,blind)),out)
