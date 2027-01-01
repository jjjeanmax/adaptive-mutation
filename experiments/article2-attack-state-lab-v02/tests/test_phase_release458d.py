import unittest
from concurrent.futures import ThreadPoolExecutor
from phase_release458d import Guard, intact, DOMAIN, REPORTS, possible

A,B,C = (0,1,2),(3,4,5),(0,1,3)


class TestRelease(unittest.TestCase):
    def test_denial_precedes_lookup_and_ignores_alias(self):
        token = object()
        g = Guard(token)
        self.assertEqual(g.release(token,A,lambda q:0),0)
        self.assertIsNone(g.release(token,C,self.fail))
        self.assertIsNone(g.release(object(),B,self.fail))
        self.assertEqual(g.release(token,B,lambda q:1),1)
        self.assertTrue(intact(g._states))

    def test_reserve_two(self):
        t = object()
        g = Guard(t,(A,B))
        self.assertIsNone(g.release(t,C,self.fail))
        for q in A,B,B,A:
            self.assertEqual(g.release(t,q,lambda _:1),1)
        with self.assertRaises(ValueError):
            Guard(t,(A,C))

    def test_validate(self):
        t = object()
        g = Guard(t)
        for q in (None,(0,0,2),(0,True,2),[0,1,2],(0,1,6)):
            with self.assertRaises(ValueError):
                g.release(t,q,self.fail)
        with self.assertRaises(ValueError):
            g.release(t,A,lambda q:2)
        self.assertEqual(g._states,DOMAIN)

    def test_pair_crosscheck(self):
        for a in REPORTS:
            for b in REPORTS:
                self.assertEqual(possible(DOMAIN,(a,b)),len(set(a)&set(b))!=2)

    def test_serialisation(self):
        t = object()
        g = Guard(t)
        with ThreadPoolExecutor(max_workers=2) as pool:
            replies = list(pool.map(lambda q:g.release(t,q,lambda _:1),(A,C)))
        self.assertEqual(replies.count(1),1)
        self.assertEqual(replies.count(None),1)
