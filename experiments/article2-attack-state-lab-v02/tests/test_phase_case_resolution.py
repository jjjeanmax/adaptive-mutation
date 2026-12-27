"""Hand checks for prior adjudications. No inference of task labels."""
import unittest

from phase_case_resolution import BOTH, EMPTY, ResolvedHistory, verdict, vote


class GuardTests(unittest.TestCase):
    def test_vote_against_all_one_record_edits(self):
        for n in range(101):
            for h in range(n+1):
                expected = verdict(h,n) | verdict(h+1,n+1) | verdict(h,n+1)
                if h:
                    expected |= verdict(h-1,n-1) | verdict(h-1,n)
                if h<n:
                    expected |= verdict(h,n-1) | verdict(h+1,n)
                v = vote(h,n)
                self.assertEqual((v.plain,v.stable),(verdict(h,n),expected))

    def test_clock_and_rejection(self):
        history = ResolvedHistory()
        history.receive(5,1,('x',),('a',),False)
        with self.assertRaises(ValueError):
            history.observe(5,1,('x',),('a',),complete=True)
        self.assertEqual(history.observe(6,1,('x',),('a',),complete=False),(EMPTY,)*4)
        with self.assertRaises(ValueError):
            history.receive(5,1,('x',),('a',),True)
        history.receive(6,1,('x',),('a',),True)
        self.assertEqual(history.observe(7,1,('x',),('a',),complete=True)[2], vote(1,2))
        for args in ((True,1),(-1,1),(2,1),(1,1.0)):
            with self.assertRaises(ValueError):
                vote(*args)

    def test_only_exact_signal_and_typed_objects(self):
        history=ResolvedHistory()
        for i in range(20):
            history.receive(i,1,('x',),('u',),True)
            history.receive(i,1,('x',),('v',),False)
            history.receive(i,1,('y',),('u',),False)
            history.receive(i,2,('x',),('u',),False)
        a,b,c,d=history.observe(20,1,('x',),('u',),complete=True)
        self.assertEqual((a,b,c,d),(vote(0,20),vote(20,40),vote(20,20),vote(20,20)))
        self.assertEqual((a.stable,b.stable,c.stable),(1,BOTH,2))
        self.assertEqual(history.observe(20,1,('x',),('v',),complete=True)[3],vote(0,20))
        self.assertEqual(history.observe(20,1,('x',),(),complete=True)[3],b)
        a,b,c,d=history.observe(20,3,('x',),('u',),complete=True)
        self.assertEqual(a,vote(20,60))
        self.assertEqual(b.total,60)
        self.assertTrue(all(v.stable==v.plain==BOTH for v in (b,c,d)))
        self.assertEqual(history.observe(20,3,('new',),(),complete=True),(EMPTY,)*4)
