import unittest

from before119 import U, assess, count, view
from matched119 import DUE, ref


def check(rows,left=10,right=50,begin=1):
    return assess([(s,a,None,0,q) for s,a,q in rows],left*U,right*U,begin*U,3)


class Preexisting(unittest.TestCase):
    def test_strict_delivery(self):
        self.assertEqual(check([(3,50,3)])['end_absent'],1)
        self.assertEqual(check([(3,10,3)])['guaranteed'],0)
        self.assertEqual(check([(3,9,3)])['guaranteed'],1)
        self.assertEqual(check([(3,10,3)])['possible'],1)

    def test_interior_loss(self):
        v=check([(3,5,3),(7,20,6),(15,30,3)])
        self.assertEqual((v['possible'],v['guaranteed'],v['end_fresh']),(1,0,1))
        v=check([(3,5,3),(7,20,6),(15,20,3)])
        self.assertEqual(v['guaranteed'],1)

    def test_newest_cut_and_expiry(self):
        self.assertEqual(check([(3,15,2),(4,7,3)])['guaranteed'],1)
        expiry=3+DUE
        self.assertEqual(check([(3,4,3)],right=expiry)['end_absent'],1)
        self.assertEqual(check([(3,4,3)],right=expiry-1)['guaranteed'],1)

    def test_cut_on_transition(self):
        v=check([(3,7,3)],begin=3)
        self.assertEqual((v['end_old'],v['possible'],v['any_match']),(1,0,1))
        v=check([(21,24,3)],begin=20)
        self.assertEqual((v['constant'],v['guaranteed'],v['end_fresh']),(0,0,1))

    def test_false_source(self):
        v=check([(3,7,5)],begin=3)
        self.assertEqual((v['end_wrong'],v['false_q5'],v['false_before_transition']),(1,1,1))
        v=check([(4,7,2)],begin=3)
        self.assertEqual((v['end_wrong'],v['false_q2'],v['false_before_transition']),(1,1,0))

    def test_previous_same_lane(self):
        row=dict(events=[dict(occurred_s=.31,received_s=.32)],
                 clients=[dict(actor='agent',time_s=.20),dict(actor='legit',time_s=.29)],
                 truth=[dict(time_s=.1,state=3)])
        item=ref.Read('s',0,'agent',3,350000000,True,(),True)
        v=view(row,item,[(190000000,205000000,None,0,3)])
        self.assertEqual((v['end_fresh'],v['guaranteed']),(1,0))
        row['clients'].pop(0)
        with self.assertRaises(ValueError):
            view(row,item,[])

    def test_pairs(self):
        good,bad=check([(4,8,3)]),check([(5,6,0)])
        r=count({1:(good,bad),2:(good,good)})
        self.assertEqual((r['left']['guaranteed'],r['right']['end_wrong'],
                          r['both']['end_fresh']),(2,1,1))


if __name__=='__main__':
    unittest.main()
