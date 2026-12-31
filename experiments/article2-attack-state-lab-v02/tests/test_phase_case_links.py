import unittest

from phase_case_links import Context, PastLinks


A, B, C, D = (0,1), (1,1), (2,1), (1,2)


class LinkTest(unittest.TestCase):
    def test_no_same_second_read(self):
        m = PastLinks()
        self.assertEqual(m.observe(1, [[A,B],[A,C],[B,C]]), [Context(0,0,-1)]*3)
        with self.assertRaises(ValueError):
            m.observe(1, [[A]])
        self.assertEqual(m.observe(2, [[A,B]]),[Context(2,2,-1)])

    def test_indirect_and_direct_are_distinct(self):
        m = PastLinks()
        m.observe(1,[[A,C]])
        m.observe(2,[[B,C]])
        self.assertEqual(m.observe(3, [[A,B]]),[Context(2,0,2)])
        self.assertEqual(m.observe(4, [[A,B]]),[Context(2,2,-1)])

    def test_typing_and_separation(self):
        m = PastLinks()
        m.observe(1, [[A,C],[B,D]])
        self.assertEqual(m.observe(2, [[B,D],[A,B]]),
                         [Context(2,-1,-1),Context(2,0,0)])
        self.assertEqual(PastLinks().observe(2,[[A,B]]),[Context(0,0,-1)])

    def test_missing_and_mixed(self):
        m = PastLinks()
        m.observe(1, [[A,C],[B,C],[D]])
        self.assertEqual(m.observe(2, [[],[A,B,D,D],[A,C,(3,1)]]),
                         [Context(-1,-1,-1),Context(2,0,1),Context(1,1,-1)])

    def test_omission_changes_only_later_context(self):
        m = PastLinks(omit_period=2)
        m.observe(1,[[A,C]])
        self.assertEqual(m.observe(2,[[B,C]]), [Context(1,0,-1)])
        self.assertEqual(m.observe(3,[[A,B]]), [Context(1,0,-1)])

    def test_embargo_boundary(self):
        m = PastLinks(lag=86400)
        m.observe(2,[[A,C],[B,C]])
        self.assertEqual(m.observe(86401, [[A,B]]),[Context(0,0,-1)])
        self.assertEqual(m.observe(86402, [[A,B]]),[Context(2,0,2)])

    def test_cap_ignores_whole_observation(self):
        m = PastLinks()
        self.assertEqual(m.observe(1,[[(0,i) for i in range(16)]+[B]]),[None])
        self.assertEqual(m.observe(2,[[A,B]]),[Context(0,0,-1)])

    def test_permutation_and_future(self):
        samples = [[A,B],[C,D]]
        a,b = PastLinks(),PastLinks()
        a.observe(1,samples)
        b.observe(1,samples[::-1])
        old = a.observe(2, [[A,C]])
        self.assertEqual(old,b.observe(2,[[C,A]]))
        a.observe(3, [[A,C]])
        self.assertEqual(old,[Context(2,0,0)])

    def test_invalid_key_does_not_change_prefix(self):
        m = PastLinks()
        with self.assertRaises(ValueError):
            m.observe(1, [[A, (1, None)]])
        self.assertEqual(m.observe(1,[[A]]), [Context(0,-1,-1)])
