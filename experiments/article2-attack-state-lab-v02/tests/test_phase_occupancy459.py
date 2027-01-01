import unittest

from phase_occupancy459 import Stream, Occupancy, Lane, action


class TimeSlices(unittest.TestCase):
    def test_strict_prefix_and_ambiguous_overlap(self):
        s = Stream()
        s.feed(1,None,'C',200)
        s.feed(2,None,'J',200)
        s.feed(3,0,None,200)
        with self.assertRaises(ValueError):
            s.view(3)
        v = s.view(4)
        self.assertEqual(v[0][0],((('C','J'),200),))
        self.assertEqual(v[1],((),-1))
        s.feed(4,1,None,200)
        self.assertEqual(v[1],((),-1))

    def test_age_is_scale_invariant(self):
        v = []
        for factor in (1,2,4):
            lane = Lane()
            for t in (1,3,7,9,10,12):
                lane.add(factor*t,('H',),200)
            v.append(lane.view(16*factor))
        self.assertEqual(v,[v[0]]*3)

    def test_loss_retains_position(self):
        s = Stream(drop=True)
        for t in range(6):
            s.feed(2*t,None,'C',200)
            s.feed(2*t+1,0,None,200)
        h = s.view(12)[0][0]
        self.assertEqual(len(h),6)
        self.assertIsNone(h[-2])
        self.assertEqual(h[-1],(('C',),200))

    def test_policy_difference_both_directions(self):
        a,b = (((('C',),200),),2), ((),-1)
        for labels,want in [([0]*3+[3,3,4,4], (True,False)),
                            ([0,0,1,1,3,3,3],(False,True))]:
            m = Occupancy(lambda *_:1)
            for q in labels:
                m.observe(a,q)
            self.assertEqual(action((a,b),m)[3:5],want)
            self.assertEqual(action((a,b),m),action((b,a),m))

    def test_unknown_never_implies_active(self):
        m = Occupancy(lambda *_:1)
        self.assertEqual(m.issue(((None,),0))[0],(63,63,63))
        self.assertEqual(action((((None,),0),((),-1)),m)[2:],(False,)*4)
