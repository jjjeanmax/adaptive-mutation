"""Small independent invariants for the analysis programs."""
import unittest
from collections import Counter
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture341 as c
from phase_request_arrival import Call
from phase_request_ingress import Grant
import transfer341 as t


class Coverage(unittest.TestCase):
    def test_equal_frequency(self):
        self.assertEqual(t.region({0:18,1:1,5:1}),35)

    def test_exact_cut(self):
        self.assertEqual(t.region({2:19,1:1}),4)
        self.assertEqual(t.region({2:18,1:1}),6)

    def test_two_sources(self):
        self.assertEqual(t.combine(Counter({0:5000}),Counter({3:12})),(1,8,9,9))
        self.assertEqual(t.combine(None,None),(63,)*4)
        self.assertEqual(t.combine(None,Counter({2:16})),(63,4,4,4))

    def test_support(self):
        hist=[[('G',200,0)]]
        self.assertEqual(t.fit(hist*11),{})
        self.assertEqual(len(t.fit(hist*12)),1)

    def test_no_current_status(self):
        ctx=t.Context()
        self.assertEqual(ctx.begin('O'),(('O',False,()),))
        with self.assertRaises(ValueError):
            ctx.begin('C')
        ctx.close(200)
        self.assertEqual(ctx.begin('C')[0],('C',True,(('O',200),)))

    def test_bounded(self):
        ctx=t.Context()
        for _ in range(50):
            ctx.begin('C')
            ctx.close(200)
        self.assertEqual(tuple(len(x[2]) for x in ctx.begin('C')),t.DEPTHS)


class Archive(unittest.TestCase):
    def setUp(self):
        self.q=Call('a','i','POST',0,3)
        self.g=Grant('a','i',0,'b',True)
        self.r=Call('t','b','GET',0,2)
        self.a=c.Archive()
        self.a.observe(10,self.q)

    def project(self):
        return [int('t' in links) for links in self.a.links]

    def test_tied(self):
        self.a.finish(10,self.q,(self.g,))
        self.a.observe(10,self.r)
        self.assertEqual(self.project(),[0]*4)

    def test_lost(self):
        self.a.finish(10,self.q,())
        self.a.observe(11,self.r)
        self.assertEqual(self.project(),[0]*4)

    def test_switch(self):
        self.a.finish(10,self.q,(self.g,))
        self.a.observe(11,self.r._replace(token='u',service=1))
        self.a.observe(12,self.r)
        self.assertEqual(self.project(),[0,1,1,0])

    def test_mismatch(self):
        make,_=c.setup()
        correct=('b','a',100000000,110000000)
        for j in range(5):
            links={}
            model=make(links)
            model.issue((100000000,self.q,(),None,None,()),subtype=None)
            self.assertTrue(model.finish('a',authorizations=(self.g,)))
            links['t']=tuple(None if k==j else x for k,x in enumerate(correct))
            self.assertEqual(model.issue((110000000,self.r,(),None,None,()),subtype=None),
                             1 if j==4 else 63)


if __name__=='__main__':
    unittest.main()
