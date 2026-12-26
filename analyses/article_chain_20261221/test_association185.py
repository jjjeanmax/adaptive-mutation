"""Synthetic clocks, relationships and analytic grades only."""
from hashlib import sha256
import unittest
import json
import association185 as m

X,Y=('User','x'),('User','y')
A,B=('Ip','a'),('Ip','b')


class Links(unittest.TestCase):
    def test_only_same_alert(self):
        rows=[(0,(1,),X),(1,(2,),A),(2,(3,),B),(2,(4,),Y),(2,(4,),Y)]
        self.assertEqual(m.describe(rows,set())[3],{(Y,B)})
        self.assertFalse(m.describe(rows,{B})[3])

    def test_unknown_not_threat(self):
        h=m.FirstTwo()
        self.assertEqual(m.vote([],h,9,None),(0,0,0))
        h.add(A,1,1)
        self.assertEqual(m.vote([(X,A)],h,9,None),(0,0,0))

    def test_known_individually(self):
        h=m.FirstTwo()
        for v in (X,A):
            h.add(v,2,1)
        self.assertEqual(m.vote([(X,A)],h,9,None),(1,-1,1))
        h.add((X,A),3,2)
        self.assertEqual(m.vote([(X,A)],h,9,None),(1,-1,-1))
        self.assertEqual(m.vote([(X,A),(X,B)],h,9,None),(1,0,0))

    def test_other_excluded_even_when_first(self):
        h=m.FirstTwo()
        for k,t in ((4,6),(4,6),(3,7),(2,8)):
            h.add(X,t,k)
        self.assertFalse(h.seen(X,7,4))
        self.assertTrue(h.seen(X,8,4))

    def test_no_peer_no_ties_no_cross_org(self):
        keys=[(1,1),(1,2),(1,3),(2,1)]
        def desc(k):
            return (None,None,None,{(X,A)})
        forecasts=m.predict(dict(zip(keys,(4,8,8,2))),{k:desc(k) for k in keys},
                            [(keys[0],keys[1])])
        self.assertEqual(forecasts[keys[1]][0],(0,0,0))
        self.assertEqual(forecasts[keys[0]][0],(0,0,0))

    def test_older_than_day(self):
        a,b,c=(1,1),(1,2),(1,3)
        f=m.predict({a:5,b:5+m.base.DAY,c:6+m.base.DAY},
                    {k:(0,0,0,{(X,A)}) for k in (a,b,c)},[(b,c)])
        self.assertEqual(f[b][1],(0,0,0))
        self.assertEqual(f[c][1],(1,-1,-1))

    def test_grading(self):
        a,b=(1,1),(1,2)
        d={k:(None,None,{A},{(X,A)}) for k in (a,b)}
        lock=sha256(json.dumps([(a,b)],separators=(',',':')).encode()).hexdigest()
        r=m.comparison([(b,a)],d,{a:[(1,-1,1)],b:[(1,-1,-1)]},{a:m.TP,b:m.BP},0,lock)
        self.assertTrue(r['passed'])
        self.assertEqual(r['organizations']['better'],1)
