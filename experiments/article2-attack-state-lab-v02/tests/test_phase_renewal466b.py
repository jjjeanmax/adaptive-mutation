from math import isclose
import unittest

from phase_renewal466b import Renewal
from phase_lag465c import Reader


class Mix(unittest.TestCase):
    def setUp(self):
        self.rows=[
            [('G',200,0),('D',200,0),('G',200,0),('C',200,0),('G',200,0)],
            [('G',200,1),('O',401,2),('O',200,2),('C',200,3),('H',200,4),('R',200,5)]
        ]

    def test_fragment_rows(self):
        model=Renewal(self.rows)
        for v,p in model.table.items():
            self.assertAlmostEqual(sum(p.values()),1)
            if v is not None:
                self.assertAlmostEqual(sum(w for z,w in p.items() if z[0]==v[0]),.75)
        # q0 has no observed exit, and C was not a first operation.
        self.assertGreater(model.table[0,('C',200)][1,('G',200)],0)
        self.assertGreater(model.table[None][0,('C',200)],0)
        self.assertEqual(len(model.table),10)

    def test_one_label(self):
        model=Renewal(self.rows[:1])
        for v,row in model.table.items():
            self.assertAlmostEqual(sum(row.values()),1)
        self.assertEqual(Reader(model).begin('G')[0],1)

    def test_equivalent_intact(self):
        model=Renewal((iter(line) for line in self.rows),'intact')
        a,b=Reader(model),Reader(model.ordinary)
        for op,code,gap in [('G',200,0),('O',None,1),('C',200,2),('J',200,0)]:
            p=a.begin(op,missing=gap)
            z=b.begin(op,missing=gap)
            self.assertEqual(p,z)
            a.finish(code)
            b.finish(code)

    def test_persistence(self):
        model=Renewal(self.rows)
        a=Reader(model)
        a.begin('G')
        a.finish(200)
        c=model.table[None]
        b=model.ordinary.row(None,0,'phase')
        evidence=lambda p: sum(w for z,w in p.items() if z[1]==('G',200))
        want=evidence(c)/(evidence(c)+evidence(b))
        posterior=sum(w for (r,v),w in a.state.items() if r==1)
        self.assertAlmostEqual(posterior,want)
        self.assertFalse(isclose(want,.5))
        for op in ('O','R','G'):
            p=a.begin(op,missing=2)
            self.assertAlmostEqual(sum(p[2]),1.)
            a.finish(None)

    def test_no_current_status(self):
        a,b=[Reader(Renewal(self.rows)) for _ in range(2)]
        one=a.begin('O')
        a.finish(401)
        two=b.begin('O')
        b.finish(200)
        self.assertEqual(one,two)
        self.assertNotEqual(a.state,b.state)
        with self.assertRaises(ValueError):
            Renewal(self.rows,'unknown')
