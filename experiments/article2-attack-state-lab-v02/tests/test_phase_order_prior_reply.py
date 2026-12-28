import unittest

from phase_order_prior_reply import ReplyCounts, History, Posterior, terms
from phase_order_scope import Evidence,Relation


def reader():
    lexicon=ReplyCounts()
    for _ in range(40):
        lexicon.add('delivery complete',False)
        lexicon.add('revised delivery address',True)
    lexicon.freeze()
    return lexicon


class PriorReply(unittest.TestCase):
    def test_mask(self):
        self.assertEqual(terms('user123 a@b.com https://test.example/path VALID'),{'valid'})

    def test_holdout(self):
        full=reader()
        part=ReplyCounts()
        for _ in range(38):
            part.add('delivery complete',False)
            part.add('revised delivery address',True)
        part.freeze()
        self.assertEqual(full.strength('revised address'),3)
        self.assertEqual(full.strength('revised address',part),0)
        with self.assertRaises(ValueError):
            full.strength('reply',full)

    def test_missing_is_distinct(self):
        a,b=History(reader()),History(reader())
        self.assertEqual(a.start(1),b.start(1))
        a.finish(1,None,False)
        b.finish(1,'',False)
        self.assertTrue(a.start(2).gap)
        self.assertFalse(b.start(2).gap)

    def test_binding_and_lag(self):
        a=History(reader())
        with self.assertRaises(ValueError):
            a.start(2)
        self.assertIsNone(a.start(1).age)
        with self.assertRaises(ValueError):
            a.start(1)
        with self.assertRaises(ValueError):
            a.finish(2,'',False)
        a.finish(1,'revised address',False)
        self.assertEqual(a.start(2).age,1)
        a.finish(2,'delivery complete',True)
        self.assertEqual(a.start(3).age,2)

    def test_frequency_gate(self):
        item=Relation(None,None,None)
        row=Evidence((1,),(1,),False,False,False,True,item,item,())
        obs=History(reader())
        one=obs.start(1)
        obs.finish(1,'revised address',False)
        two=obs.start(2)
        for k in ('joint','source','operation'):
            m=Posterior(k)
            with self.assertRaises(ValueError):
                m.predict(row,one)
            for _ in range(200):
                m.teach(row,one,False)
                m.teach(row,two,True)
            m.freeze()
            with self.assertRaises(ValueError):
                m.teach(row,one,False)
            if k!='operation':
                self.assertIs(m.predict(row,one)[2],False)
                self.assertIs(m.predict(row,two)[2],True)
            else:
                self.assertEqual(m.predict(row,two),m.predict(row,two._replace(peak=0,age=None)))
