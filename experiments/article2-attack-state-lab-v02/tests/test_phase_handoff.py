"""Exhaustive exercise mapping, ownership, timing and contradiction checks."""
from itertools import product, permutations
import unittest

from phase_handoff import ALL, DUE_NS, Answer, Insert, Invocation, Ticket, at_use, infer


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.key = Invocation('s','op',1,'c')
        self.event = Insert(self.key,2,('k','body'),'bit',10,20)
        self.ticket = Ticket(self.key,((0,1),(1,2)))

    def test_explicit_closed_world(self):
        for option in (None,False,1,'yes'):
            self.assertEqual(infer(self.ticket,self.event,20,exercise=option),Answer())
        self.assertEqual(infer(self.ticket,self.event,20),Answer())
        self.assertEqual(infer(self.ticket,self.event,20,exercise=True).full,(2,3))

    def test_possible_in_both_realizations(self):
        for (a,b,c), target, cached, h in product(permutations(range(3)),range(3),
                                                  (False,True),range(1,6)):
            ticket = Ticket(self.key,((a,b),(c,b)))
            cols = ('k','body')
            if not cached and h<=3:
                cols += ('k','body' if h==2 else 'k')
            event = self.event._replace(receiver=target,columns=cols,
                                        kind=('integer','bit','bit','text','blob')[h-1])
            model = infer(ticket,event,21,exercise=True)
            correct = 0 if target==b else h
            for output in model:
                self.assertIn(correct,output)
            self.assertEqual(model.full, (2,3) if cached and correct in (2,3) else (correct,))
            self.assertTrue(set(model.full) <= set(model.kind) & set(model.columns))

    def test_unreliable_enrollment(self):
        for docs in (((),(1,)),((1,),(2,)),((0,0),(0,1)),((True,),(1,)),((3,),(1,2))):
            self.assertEqual(infer(Ticket(self.key,docs),self.event,22,exercise=True),Answer())
        self.assertEqual(infer(Ticket(self.key,((1,2),(2,1))),self.event,22,
                               exercise=True).full,(0,2,3))

    def test_mismatch_and_damage(self):
        for key in (self.key._replace(serial=True),self.key._replace(serial=2),
                    self.key._replace(session='t'),self.key._replace(task='other'),
                    self.key._replace(call='other')):
            self.assertEqual(infer(self.ticket,self.event._replace(key=key),22,exercise=True),Answer())
            self.assertEqual(at_use((2,),self.key,key,10,20,21),ALL)
        for event in (None,self.event._replace(receiver=False),self.event._replace(start=21),
                      self.event._replace(columns=('k',[])),self.event._replace(kind=''),
                      self.event._replace(columns=('k','body','k','k'),kind='blob')):
            self.assertEqual(infer(self.ticket,event,22,exercise=True),Answer())

    def test_expiry(self):
        for at in (19,DUE_NS+10):
            self.assertEqual(infer(self.ticket,self.event,at,exercise=True),Answer())
            self.assertEqual(at_use((2,),self.key,self.key,10,20,at),ALL)
        self.assertEqual(at_use((2,),self.key,self.key,10,20,DUE_NS+9),(2,))
        for codes in ((True,),(),(1,1),(2,1),(6,)):
            self.assertEqual(at_use(codes,self.key,self.key,10,20,21),ALL)
