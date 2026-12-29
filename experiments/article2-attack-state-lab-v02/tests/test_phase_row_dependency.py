import unittest

from phase_row_dependency import ALL, Estimate, Job, Need, comparison, estimate, selected

A = Job(1,2,0,3)
ROWS = (0,1,2)
ALT = (0,4,2)


class DependencyTest(unittest.TestCase):
    def test_equal_counts_and_set_union(self):
        for field in (3,5):
            a = A._replace(field=field)
            b = a._replace(consumer=1)
            for x,assigned,requested in ((a,ROWS,ALT),(b,(3,4,5),(3,1,5))):
                p = estimate(x,assigned,Need(x,requested))
                self.assertEqual(p.added,frozenset(requested)-set(assigned))
                self.assertEqual((p.forced,p.cautious),(1<<field,1|(1<<field)))
                self.assertEqual([comparison(x,p,i) for i in range(1,5)],[-1,0,1,1])

    def test_order_and_subset(self):
        for w in ((1,0,2),(1,)):
            p = estimate(A,ROWS,Need(A,w))
            self.assertEqual((p.forced,p.cautious),(1,9))
            self.assertEqual([comparison(A,p,i) for i in range(1,5)],[-1]*4)

    def test_ownership(self):
        for changes in (dict(attempt=2),dict(version=3),dict(consumer=1),
                        dict(field=5),dict(attempt=True),dict(consumer=False)):
            other = A._replace(**changes)
            p = estimate(A,ROWS,Need(other,ALT))
            self.assertEqual(p,Estimate(A,None,ALL,ALL))
            self.assertEqual(comparison(A,p,3),-1)
            with self.assertRaises(ValueError):
                comparison(other,p,4)

    def test_missing_and_malformed(self):
        for bad in ((),[2],(2,2),(False,),(-1,),(16,),("1",),None):
            self.assertEqual(estimate(A,ROWS,Need(A,bad)).cautious,ALL)
            self.assertEqual(estimate(A,bad,Need(A,ALT)).forced,ALL)
        self.assertEqual(estimate(A,ROWS,None),Estimate(A,None,63,63))

    def test_reject_inconsistent(self):
        p = estimate(A,ROWS,Need(A,ALT))
        for bad in (dict(added=None),dict(added=frozenset()),dict(forced=1),
                    dict(cautious=8),dict(forced=8.0),dict(added=frozenset([16]))):
            with self.assertRaises(ValueError):
                comparison(A,p._replace(**bad),1)
        for arm in (0,5,True):
            with self.assertRaises(ValueError):
                comparison(A,p,arm)

    def test_recheck_on_actual_positions(self):
        self.assertEqual(selected(ROWS,ALT,1),(0,2))
        self.assertEqual(selected(ROWS,ROWS,1),ROWS)
        self.assertEqual(selected(ROWS,ALT,0),())
        self.assertEqual(selected(ROWS,ALT,-1),ALT)
        for bad in (True,2,None):
            with self.assertRaises(ValueError):
                selected(ROWS,ALT,bad)

    def test_stale_delivery(self):
        p = estimate(A,ROWS,Need(A,ALT))
        with self.assertRaises(ValueError):
            comparison(A._replace(attempt=2),p,3)
        with self.assertRaises(ValueError):
            estimate(A._replace(field=2),ROWS,None)

    def test_all_subsets(self):
        for x in range(1,16):
            assigned = tuple(j for j in range(4) if x & 1<<j)
            for y in range(1,16):
                waiting = tuple(j for j in range(4) if y & 1<<j)
                p = estimate(A,assigned,Need(A,waiting))
                self.assertEqual(p.forced,8 if y & ~x else 1)
                self.assertEqual(comparison(A,p,3),comparison(A,p,4))
                self.assertEqual(sum(1<<j for j in selected(assigned,waiting,1)),x&y)
