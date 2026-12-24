import unittest

import residual120 as r

M=1_000_000


class Bucket(unittest.TestCase):
    def test_exact_time_and_new_interval(self):
        ref=([0,100*M],[0,2])
        v=r.cell()
        r.account(v,ref,350*M-1,(200*M,205*M,0))
        r.account(v,ref,350*M,(200*M,205*M,3))
        r.account(v,ref,450*M,None)
        self.assertEqual(v['later'],{'wrong':1,'absent':1})
        self.assertEqual(v['wrong_later'],{'3':1})
        self.assertEqual(v['first_250'],{'wrong':1})
        self.assertEqual(v['changed'],{'stable':2})

    def test_crossed_boundary_or_wrong_before(self):
        ref=([0,100*M],[0,2])
        v=r.cell()
        for arrival in (90,105):
            r.account(v,ref,110*M,(80*M,arrival*M,0))
        r.account(v,ref,150*M,(120*M,125*M,6))
        self.assertEqual(v['changed'],{'to_receipt':1,'after_receipt':1})
        self.assertEqual(v['all'],{'uncertain':1,'wrong':2})
        self.assertEqual(v['missing'],{'early':3})


if __name__=='__main__':
    unittest.main()
