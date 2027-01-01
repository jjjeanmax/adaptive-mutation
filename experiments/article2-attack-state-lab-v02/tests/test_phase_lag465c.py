import unittest

from phase_lag465c import LagModel,Reader
from phase_censor465 import Reader as Earlier


class Lag(unittest.TestCase):
    def setUp(self):
        self.lines=[[('G',200,0),('O',200,0),('C',200,0),('G',200,0)],
                    [('G',200,1),('O',401,2),('O',200,2),('C',200,3)]]
        self.model=LagModel((iter(r) for r in self.lines),2)

    def test_exact_counts(self):
        m=self.model
        v=0,('G',200)
        z=0,('C',200)
        self.assertEqual(m.freq[2,v,True],{z:1})
        self.assertEqual(m.freq[2,v[1],False][(2,('O',200))],1)
        self.assertEqual(m.freq[2,None,True].total(),2)
        self.assertEqual(m.freq[3,None,True].total(),2)
        self.assertNotIn((4,None,True),m.freq)
        self.assertAlmostEqual(m.row(v,1,'phase')[z],(.5+.5*m.row(v,1,'power')[z]))
        self.assertAlmostEqual(m.row(v,1,'direct')[z],(1+m.row(v,1,'power')[z])/3)

    def test_rows(self):
        m=self.model
        for v in m.base.rows:
            for gap in (0,1,2,3):
                for mode in ('power','direct','phase'):
                    row=m.row(v,gap,mode)
                    self.assertAlmostEqual(sum(row.values()),1)
                    if gap in (0,3):
                        self.assertEqual(row,m.row(v,gap,'power'))

    def test_power_matches_sequential(self):
        a,b=Reader(self.model,'power'),Earlier(self.model.base)
        for op,k,gap in [('G',200,0),('O',None,1),('C',200,2),('G',None,0)]:
            s,t=a.begin(op,missing=gap),b.begin(op,missing=gap)
            self.assertEqual(s[0],t[0])
            for x,y in zip(s[2],t[2]):
                self.assertAlmostEqual(x,y)
            a.finish(k)
            b.finish(k)

    def test_stream(self):
        a=Reader(self.model)
        for n in (False,-1,65):
            with self.assertRaises(ValueError):
                a.begin('O',missing=n)
        with self.assertRaises(ValueError):
            a.finish(401)
        a.begin('G')
        with self.assertRaises(ValueError):
            a.begin('O',missing=1)
        a.finish(404)
        self.assertEqual(a.state,{None:1.0})
        self.assertEqual(a.begin('X',missing=2)[0],63)


if __name__=='__main__':
    unittest.main()
