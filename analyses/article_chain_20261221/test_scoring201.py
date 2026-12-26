import unittest

from score201 import row_score
from score201b import deposited
from score201c import clocks
from phase_request_once import Work


class AuditTest(unittest.TestCase):
    def setUp(self):
        self.trace = [100,102,108,115,117,118,120,125]
        self.ctrl = [[50,51,52,53,53,53,70,72],1,1]
        self.normal = [self.trace,1,1,103,114,126,126,127,63,2,'sampled',2]
        self.w = Work('a','b',1,'0',0,0)

    def verify(self):
        return row_score(self.w,1,0,self.ctrl,self.normal)

    def test_strict_on_control_and_first_use(self):
        self.assertEqual(self.verify()['strict_false'],1)
        self.ctrl[0][6] = 68
        self.assertEqual(self.verify()['strict'],0)
        self.assertEqual(self.verify()['before_use'],1)
        self.trace[5] = 120
        self.assertEqual(self.verify()['before_use'],0)

    def test_wrong_sum(self):
        self.normal[2] += 1
        with self.assertRaises(ValueError):
            self.verify()

    def test_late_before_ready(self):
        self.normal[4] = 115
        with self.assertRaises(ValueError):
            self.verify()

    def test_only_one_changed(self):
        self.assertEqual(deposited([1,0],[1,8],8),'right')
        self.assertEqual(deposited([2,4],[10,4],8),'left')
        for pair in ((3,11),(2,4),(2,13)):
            with self.assertRaises(ValueError):
                deposited([2,4],pair,8)

    def test_early_order_may_expire_before_use(self):
        outside = 280000000
        base = [[0,outside,outside,outside,outside,outside+25,outside+26],1]
        seen = [[0,outside,outside+5,outside+7,outside+8,outside+20,outside+21],
                1,outside+22,[2,2],['match',3]]
        v = clocks(seen,base)
        self.assertEqual((v['strict'],v['after_start'],v['preparation_expired']),(0,1,1))
        self.assertEqual((v['raw_wrong'],v['wrong'],v['correct']),(1,0,0))

    def test_invalid_claim_for_mixed_set(self):
        base = [[10,11,11,11,12,25,26],1]
        v = [[10,11,12,13,14,20,21],1,22,[63,2],['match',1]]
        with self.assertRaises(ValueError):
            clocks(v,base)
