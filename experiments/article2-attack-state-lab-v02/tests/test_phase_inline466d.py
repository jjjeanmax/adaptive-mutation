import unittest

from phase_inline466d import Blended,Inline,bind
from phase_admission466 import compile_lag
from phase_renewal466b import Renewal
from phase_lag465c import Reader


class Local(unittest.TestCase):
    def setUp(self):
        self.rows=[
            [('G',200,0),('D',200,0),('G',200,0),('C',200,0),('G',200,0)],
            [('G',200,1),('O',401,2),('O',200,2),('C',200,3),('H',200,4),('R',200,5)]
        ]
        self.model=Blended(self.rows)
        self.table=compile_lag(self.rows,self.model,max_gap=0)

    def test_equal_marginal(self):
        a,b=Reader(self.model),Reader(Renewal(self.rows,'flat'))
        for op,k in [('D',200),('G',200),('O',401),('C',200),('O',None),('R',200)]:
            x=a.begin(op)
            y=b.begin(op)
            self.assertEqual(x[:2],y[:2])
            for v,w in zip(x[2],y[2]):
                self.assertAlmostEqual(v,w)
            a.finish(k)
            b.finish(k)

    def test_follow(self):
        a=Inline(bind(self.table))
        row=0
        for op,k in [('D',200),('G',200),('O',401),('C',200),('O',404),('R',200)]:
            t,m=a.accept(op)
            mask,nexts=self.table[row][0][op]
            self.assertEqual(mask,m)
            a.release(t,k)
            row=nexts.get(k,0)
        a.close()
        with self.assertRaises(ValueError):
            a.accept('X')

    def test_incomplete(self):
        a=Inline(bind(self.table))
        t,_=a.accept('G')
        with self.assertRaises(ValueError):
            a.accept('G')
        with self.assertRaises(ValueError):
            a.release((1,'G'),200)
        a.release(t,None)
        self.assertEqual(a.accept('O')[1],63)
