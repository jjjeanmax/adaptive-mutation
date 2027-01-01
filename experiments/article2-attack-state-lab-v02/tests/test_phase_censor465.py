import unittest

from phase_censor465 import Reader, Filter, _step
from phase_balance464d import Segment
from phase_preflight464e import Emissions, Observer


class TestCensor(unittest.TestCase):
    def setUp(self):
        self.lines=[[('G',200,0),('O',200,0),('C',200,0)],
                    [('G',200,1),('O',401,2),('O',200,2),('C',200,3)]]
        self.base=Filter(self.lines)

    def test_equivalent_without_gap(self):
        for loss in (None,401,200):
            a=Reader(self.base)
            b=Observer(Emissions(Segment(self.lines),self.lines))
            for op,c in [('G',200),('O',loss),('C',None),('C',404),('R',200)]:
                x,y=a.begin(op),b.begin(op)
                self.assertEqual(x[:2],y[:2])
                for p,q in zip(x[2],y[2]):
                    self.assertAlmostEqual(p,q)
                a.finish(c)
                b.finish(c)

    def test_exact_gap(self):
        for skipped in range(5):
            prior={None:1}
            for _ in range(skipped):
                prior=_step(prior,self.base.rows)
            masses=[0.0]*6
            for v,p in prior.items():
                for z,w in self.base.rows[v].items():
                    if z[1][0]=='C':
                        masses[z[0]]+=p*w
            r=Reader(self.base)
            reply=r.begin('C',missing=skipped)
            for x,y in zip(reply[2],masses):
                self.assertAlmostEqual(x,y/sum(masses))

    def test_mixture(self):
        for bridge in (False,True):
            m=Filter(self.lines,bridge=bridge,latent=True)
            for v,row in m.rows.items():
                self.assertAlmostEqual(sum(row.values()),1)
                for z in row:
                    expected=0
                    a=row
                    for weight in (.8,.16,.032,.0064,.0016):
                        expected+=weight*a[z]
                        a=_step(a,m.rows)
                    first=dict((state,w) for state,q,w in m.options(v,*z[1]))
                    self.assertAlmostEqual(first[z],expected)

    def test_bridge_and_iterator(self):
        alt=Filter((iter(line) for line in self.lines),bridge=True)
        self.assertEqual(alt.rows[None],self.base.rows[None])
        v=(1,('G',200))
        for z,w in self.base.rows[v].items():
            self.assertAlmostEqual(alt.rows[v][z],.8*w+(.1 if z[0]==2 else 0))
        self.assertEqual(alt.rows[(0,('C',200))],self.base.rows[(0,('C',200))])

    def test_missing_inside(self):
        a=Reader(self.base)
        a.begin('G')
        a.finish(200)
        state=a.state
        b=Reader(self.base)
        b.state=_step(_step(state,self.base.rows),self.base.rows)
        self.assertEqual(a.begin('C',missing=2),b.begin('C'))
        a.finish(None)
        b.finish(None)
        self.assertEqual(a.state,b.state)

    def test_no_lookahead(self):
        a,b=Reader(self.base),Reader(self.base)
        self.assertEqual(a.begin('O'),b.begin('O'))
        a.finish(401)
        b.finish(200)
        self.assertNotEqual(a.begin('O')[2],b.begin('O')[2])

    def test_reject_invalid(self):
        r=Reader(self.base)
        for missing in (-1,65,True,0.5):
            with self.assertRaises(ValueError):
                r.begin('G',missing=missing)
        with self.assertRaises(ValueError):
            Reader(Filter(self.lines,latent=True)).begin('C',missing=1)
        with self.assertRaises(ValueError):
            r.finish(401)
        r.begin('G')
        with self.assertRaises(ValueError):
            r.begin('C')
        with self.assertRaises(ValueError):
            r.finish(False)


if __name__=='__main__':
    unittest.main()
