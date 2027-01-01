import unittest

from phase_forward464c import Forward, Transitions, report


class Filter(unittest.TestCase):
    def setUp(self):
        self.data=[[('G',200,0),('R',200,0)],[('O',401,2),('R',200,5)]]

    def test_exact_posterior(self):
        m=Forward(Transitions(self.data))
        m.feed(None,'O',401)
        self.assertEqual(m.feed(0,None,401)[0],4)
        m.feed(None,'R',200)
        mask,cover,p=m.feed(0,None,200)
        self.assertEqual(mask,32)
        self.assertEqual(cover,32)
        self.assertAlmostEqual(p[5],(.98+.02/4)/(.98+.02/2))
        m.finish()

    def test_lost_and_matching(self):
        for lane in (0,1):
            m=Forward(Transitions(self.data))
            m.feed(None,'O',401)
            m.feed(None,'G',200)
            first=m.feed(lane,None,None)
            self.assertEqual(first[:2],(5,5))
            self.assertAlmostEqual(first[-1][2],.5)
            self.assertEqual(m.feed(1-lane,None,401)[0],4)
            self.assertEqual(first[:2],(5,5))
            m.feed(None,'R',200)
            self.assertEqual(m.feed(lane,None,200)[0],1)
            m.finish()

    def test_sums_and_ties(self):
        self.assertEqual(report([2,2,1,0,0,0])[:2],(3,7))
        self.assertEqual(report([97,1,1,1,0,0])[:2],(1,1))
        m=Forward(Transitions(self.data))
        m.feed(None,'D',200)
        self.assertEqual(m.feed(1,None,200)[:2],(63,63))
        m.finish()

    def test_phase_and_no_phase(self):
        rows=[[('O',401,2),('C',200,3),('R',200,5)],[('G',200,0),('C',200,0),('R',200,0)]]
        for use in (True,False):
            m=Forward(Transitions(rows,phase=use))
            for o,c,_ in rows[0]:
                m.feed(None,o,c)
                ans=m.feed(1,None,c)
            self.assertEqual(ans[0],32 if use else 33)
            m.finish()

    def test_codes(self):
        for use in (True,False):
            m=Forward(Transitions([[('O',200,0)],[('O',401,2)]],codes=use))
            m.feed(None,'O',401)
            self.assertEqual(m.feed(0,None,None)[0],4 if use else 5)
            m.finish()

    def test_invalid(self):
        m=Forward(Transitions(self.data))
        with self.assertRaises(ValueError):
            m.feed(None,'G',None)
        with self.assertRaises(ValueError):
            m.feed(True,None,200)
        m.feed(None,'G',200)
        with self.assertRaises(ValueError):
            m.finish()
        with self.assertRaises(ValueError):
            m.feed(0,None,401)


if __name__=='__main__':
    unittest.main()
