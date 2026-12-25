import unittest

from limits165 import LIMIT, TICK, external_room, groups, project, within


def sample():
    return [1000,1100,1200,1200,1400,1500,1500,1600,1600,1800,8,1]


class TestTimeLimits(unittest.TestCase):
    def test_strict_boundaries_and_budget(self):
        for j in (1,4,7):
            x = sample()
            x[j] = x[2]
            self.assertFalse(within(x,sample()))
        z = sample()
        z[7] = 1000
        self.assertFalse(within(sample(),z,200))
        self.assertTrue(within(sample(),z,300))
        late = [t+LIMIT-1200 for t in sample()[:-2]]+[8,1]
        z[7] = LIMIT+500
        self.assertFalse(within(late,z))

    def test_shift_preserves_ties_and_local_width(self):
        row = sample()
        row[2] = row[1]
        self.assertFalse(within(row,sample(),500))
        row[4] = row[1]+TICK
        self.assertFalse(within(row,sample(),500,room=True))
        row[4] += TICK
        self.assertTrue(within(row,sample(),500,room=True))

    def test_same_saving_for_each_sibling(self):
        raw = ([None,500,None,100,200,5000,6000],[sample(),sample()])
        service = ([900,600,None,100,200,5000,6000],[sample(),sample()])
        service[1][0][0] = 900
        service[1][1] = [t+2000 for t in sample()[:-2]]+[8,1]
        costs = groups([raw,None,None,service])
        self.assertEqual(costs,(300,400,-100,400))
        # A second credit of 300 ns would incorrectly rescue this sibling.
        raw[1][1][7] = 2800
        x = project(service[1][1],raw[1][1],sample(),costs,present=True)
        self.assertFalse(x['free'])

    def test_no_answer_no_credit(self):
        x = project(sample(),sample(),sample(),(100,100,0,100),present=False)
        self.assertFalse(any(x.values()))

    def test_savings_are_bounded_by_decode_in_overlap_case(self):
        z = sample()
        z[7] = 1100
        x = project(sample(),z,sample(),(300,0,0,100),present=True)
        self.assertFalse(x['overlap'])
        self.assertTrue(x['free'])
        with self.assertRaises(ValueError):
            project(sample(),z,sample(),(350,0,0,100),present=True)

    def test_trace_does_not_relax_primary(self):
        z = sample()
        z[7] = 1100
        x = project(sample(),z,sample(),(100,0,0,100),present=True)
        self.assertTrue(x['free_trace_deadline'])
        self.assertFalse(x['free'] or x['free_both'])

    def test_six_stamp_error(self):
        row = sample()
        row[1],row[4] = 1000,1500
        raw = sample()
        raw[7] = 1400
        self.assertFalse(within(row,raw,100,error=50))
        self.assertTrue(within(row,raw,100,error=49))

    def test_outer_bound_is_strict(self):
        raw = sample()
        raw[5] = raw[0]+TICK
        self.assertFalse(external_room(raw))
        raw[5] += TICK
        self.assertTrue(external_room(raw))
