"""Field-level and same-document controls for a passive diagnostic."""
from pathlib import Path
import unittest

import score277a as s
import capture277a as c
from phase_order_relevance import compare,terms


class Context(unittest.TestCase):
    def test_unknown(self):
        for x in ('',None,False,{},'and it'):
            self.assertEqual(compare('loan',x,True),(1,0,0,0,0))
            self.assertEqual(compare(x,'loan',None),(0,0,0,0,0))

    def test_policy_is_separate(self):
        self.assertEqual(compare('renew loan','loan renewal',False),(2,1,2,2,0))
        self.assertEqual(compare('annual summary','annual summary',None),(0,1,1,0,0))
        self.assertEqual(compare('annual summary','other thing',True),(1,2,2,2,0))
        self.assertEqual(compare('annual summary','other thing',False),(2,2,2,2,2))

    def test_words(self):
        self.assertEqual(terms('Tickets & duties'),('ticket','duty'))
        self.assertEqual(compare('review meeting room','meeting rooms',True).phrase,1)
        self.assertEqual(compare('review meeting room','room meeting',True).phrase,2)

    def test_different_topic(self):
        paths=[Path(v) for v in ('a/1','a/2','b/1','c/1')]
        self.assertEqual(c.next_domain(paths,0),paths[2])
        self.assertEqual(c.next_domain(paths,3),paths[0])
        with self.assertRaises(ValueError):
            c.next_domain(paths[:2],0)


class PairTests(unittest.TestCase):
    def setUp(self):
        self.a=(1,'1'*20,'x',13,'A',frozenset({'A','B'}),True,True)
        self.b=(2,'2'*20,'y',13,'A',frozenset({'A','B'}),True,True)

    def test_related_claims(self):
        y=s.match('strict',[self.a,self.a,self.b,self.b,self.b])
        self.assertEqual((y['pairs'],y['groups'],y['assigned/word'],y['assigned/word/whole']),(6,1,6,1))
        z=s.match('strict',[self.a,self.b,(2,'0'*20,*self.b[2:])])
        self.assertEqual((z['assigned/word'],z['assigned/word/whole']),(1,0))

    def test_unmatched(self):
        for field,new in ((3,None),(3,12),(4,'B'),(5,frozenset({'B'}))):
            b=list(self.b)
            b[field]=new
            self.assertEqual(s.match('strict',[self.a,b])['pairs'],0)
            if field==5:
                self.assertEqual(s.match('broad',[self.a,b])['pairs'],1)

    def test_literal(self):
        b=(*self.b[:-1],False)
        self.assertEqual(s.match('visible_literal',[self.a,b])['pairs'],0)
        self.assertEqual(s.match('visible',[self.a,b])['pairs'],1)

    def test_no_class_no_pass(self):
        self.assertFalse(s.gate({'appropriate':{'assigned/visible':dict(n=0)}},{},'assigned/visible'))


if __name__=='__main__':
    unittest.main()
