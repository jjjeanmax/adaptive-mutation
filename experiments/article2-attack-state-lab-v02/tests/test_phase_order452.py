from itertools import product
from unittest import TestCase

from phase_order452 import (Snapshot, Reader, SAME, FOREIGN, UNKNOWN, NORMAL,
                            MAP, OBJECT, match)


class OrderTests(TestCase):
    def setUp(self):
        self.reader = Reader(7,8)
        self.key = (1,3,5,7)
        self.rows = [k for k in product((1,2),(3,4),(5,6),(7,8))]
        self.a, self.b = [frozenset(k for k in self.rows if sum(k)%2 == p)
                          for p in (0,1)]

    def test_projections(self):
        for rows in self.a,self.b:
            s = Snapshot(1,1,rows,True)
            for k in self.rows:
                self.assertEqual(match(1,k,1,s,True), SAME)
                self.assertEqual(match(1,k,1,s), SAME if k in rows else FOREIGN)
                m = self.reader.issue(1,k,1,s).phases
                self.assertEqual(m,NORMAL if k in rows else MAP if k[3]==7 else OBJECT)

    def test_unavailable(self):
        for s in (None, Snapshot(1,1,self.a,False), Snapshot(1,2,self.a,True),
                  Snapshot(2,1,self.a,True)):
            d = self.reader.issue(1,self.key,1,s)
            self.assertEqual((d.scope,d.phases),(UNKNOWN,NORMAL|MAP))

    def test_closed_empty(self):
        self.assertEqual(match(1,self.key,1,Snapshot(1,1,frozenset(),True)), FOREIGN)

    def test_renew(self):
        r = self.reader
        d = r.issue(1,self.key,1,Snapshot(1,1,self.a,True))
        s = Snapshot(1,2,self.b,True)
        self.assertEqual(r.use(d,1,self.key,2,s).scope,FOREIGN)
        self.assertEqual(r.use(d,1,self.key,2,None).scope,UNKNOWN)
        self.assertEqual(r.use(d,1,(2,3,5,7),2,s).scope,UNKNOWN)
        self.assertEqual(r.use(d,2,self.key,2,Snapshot(2,2,self.b,True)).scope,UNKNOWN)
        self.assertEqual(d.scope,SAME)

    def test_errors_are_not_intent(self):
        for rows in self.a,self.b:
            s = Snapshot(1,1,rows,True)
            self.assertEqual(self.reader.issue(1,self.key,1,s,conservative=True).phases, NORMAL|MAP)

    def test_malformed_data(self):
        for key in [(1,2,3),(True,2,3,4),(1,2,0,4),(1,2,"3",4)]:
            self.assertRaises(ValueError,match,1,key,1,None)
        self.assertRaises(ValueError, Snapshot,1,1,set(self.a),True)
        self.assertRaises(ValueError, Snapshot,1,1,self.a,1)
        self.assertRaises(ValueError, Snapshot,1,False,self.a,True)
        self.assertRaises(ValueError, self.reader.issue,1,(1,2,3,4),1,None)
        self.assertRaises(ValueError, Reader,1,1)
