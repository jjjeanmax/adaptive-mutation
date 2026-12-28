import unittest
import capture294u as collect
import audit294u as review


class TestIndependent(unittest.TestCase):
    def test_schedule(self):
        trials=collect.design()
        self.assertEqual(len(trials),512)
        self.assertEqual(trials,review.design())
        self.assertEqual(len({tuple(d) for d in trials}),512)

    def test_choice(self):
        self.assertEqual(collect.identify(2,[23,13],(2,13)),1)
        self.assertEqual(collect.identify(2,[23,13],(2,23)),0)

    def test_old(self):
        self.assertEqual(collect.identify(2,[23,13],(1,13)),-1)

    def test_lost(self):
        self.assertEqual(collect.identify(2,[23,13],None),-1)

    def test_collision(self):
        self.assertEqual(collect.identify(2,[23,23],(2,23)),-1)

    def test_unknown(self):
        self.assertEqual(collect.identify(2,[1,7],(2,11)),-1)

    def test_reference(self):
        for s in range(1,30):
            for common in (False,True):
                for i in (0,1):
                    head=[s+1,s+1] if common else ([s+1,s+2] if s%2 else [s+2,s+1])
                    seq=[[v]*8+list(range(s+j+2,s+j+10))*3 for j,v in enumerate(head)]
                    u=s*s+sum(x*x for x in seq[i])
                    v=sum(x*x for x in seq[1-i])
                    self.assertEqual(review.truth(s,32,common,[u,v,u+v])[0],i)

    def test_wrong_sum(self):
        with self.assertRaises(ValueError):
            review.truth(1,8,False,[73,32,106])

    def test_wrong_output_order(self):
        with self.assertRaises(ValueError):
            review.truth(1,8,False,[32,73,105])

    def test_wrong_delivery(self):
        with self.assertRaises(ValueError):
            review.channel(1,[1,[3,7],[1,3],12,0,14],[1,1,16],[3,7],[1,3])

    def test_early_claim(self):
        with self.assertRaises(ValueError):
            review.channel(1,[1,[3,7],[1,3],12,0,14],[1,0,13],[3,7],[1,3])

    def test_exact_boundary(self):
        self.assertEqual(review.deadlines(1,4,9,7,9,16,True),(True,False,False,False))

    def test_earlier_control(self):
        self.assertEqual(review.deadlines(1,4,9,7,8,7,True),(True,True,True,False))

    def test_queue_disagrees(self):
        self.assertEqual(review.deadlines(1,4,9,7,8,14,False),(True,True,False,False))

    def test_limit(self):
        self.assertEqual(review.deadlines(1,4,260000000,7,250000002,300000000,True),
                         (True,False,False,False))

    def test_trace(self):
        t=[(i,j) for i in (1,2) for j in (1,2,4,5,3)]
        self.assertLess(review.valid_trace(t,1)[1,5],4)
        t[2],t[3]=t[3],t[2]
        with self.assertRaises(ValueError):
            review.valid_trace(t,1)

    def test_marker_missing(self):
        t=[(i,j) for i in (1,2) for j in (1,2,4,5,3)]
        with self.assertRaises(ValueError):
            review.valid_trace(t[:-1],1)


if __name__=='__main__':
    unittest.main()
