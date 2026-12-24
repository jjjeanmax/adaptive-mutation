import unittest

from check119 import bound, apply
from phase_renewal_check import CheckedRenewal, CheckedReceiver
from test_renewal119 import check, packet, STEP, ALL


class TestFollowup(unittest.TestCase):
    def test_require_two(self):
        r=CheckedRenewal()
        self.assertEqual(check(r,4,1,6,1,990000),6)
        self.assertEqual(check(r,5,1,6,1,900000),1)
        self.assertEqual(check(r,6,1,0,1,900000),6)
        self.assertEqual(check(r,7,6,6,1,660000),6)
        self.assertEqual(check(r,8,6,1,1,660000),1)
        self.assertEqual(check(r,9,3,6,3,900000),3)

    def test_holdouts(self):
        r=CheckedRenewal('interval1')
        self.assertEqual(check(r,4,1,6,1,830000),6)
        self.assertEqual(check(r,5,1,6,1,950000),6)
        self.assertEqual(check(r,6,6,1,1,720000,final=True),1)
        self.assertFalse(r.entries)

    def test_receiver(self):
        rx=CheckedReceiver()
        self.assertEqual(rx.receive(dict(packet(4,6),mode='twice'),4*STEP).possible,ALL)
        self.assertEqual(rx.receive(dict(packet(5,1),mode='twice'),5*STEP).possible,(1,))
        self.assertEqual(rx.receive(dict(packet(6,1,True),mode='twice'),6*STEP).possible,ALL)

    def test_missing(self):
        r=CheckedRenewal()
        check(r,4,1,6,1,900000)
        check(r,5,6,6,6,-1,status='missing_source')
        self.assertEqual(check(r,6,1,6,1,900000),6)

    def test_fixed_winner(self):
        base=[('s',0,0,0,850000)]*4+[('s',0,0,1,910000)]
        other=[('s',0,1,1,910000)]*5
        v=bound(base+other)
        self.assertFalse(v['feasible'])
        self.assertEqual(v['violations'],[['s',0,0,5,4,1,0]])
        self.assertTrue(bound(base[:-1]+other)['feasible'])

    def test_coverage(self):
        v=bound([('n',1,5,6,-1)])
        self.assertEqual(v['insufficient'],[['n',5,1,1,1,0]])

    def test_compare_to_exhaustive_search(self):
        from itertools import product
        # Two scores, two winners and both acceptance boundaries, including ties.
        for a,b,c,d in product((510000,910000), repeat=4):
            records=[('x',0,0,0,a)]*4+[('x',0,0,1,b)]+[('x',1,1,1,c)]*4+[('x',1,1,0,d)]
            records += [('y',0,0,0,910000)]*19+[('y',0,0,1,910000)]
            def valid(theta):
                counts={}
                for profile,lane,truth,top,p in records:
                    bucket=counts.setdefault((profile,lane,truth),[0,0,0])
                    bucket[0] += 1
                    if p>=theta[top]:
                        bucket[1 if top==truth else 2] += 1
                return all(5*h>=4*n and 20*w<=n for n,h,w in counts.values())
            expected=any(valid(t) for t in product((510000,910000,910001), repeat=2))
            self.assertEqual(bound(records)['feasible'],expected)


if __name__=='__main__':
    unittest.main()
