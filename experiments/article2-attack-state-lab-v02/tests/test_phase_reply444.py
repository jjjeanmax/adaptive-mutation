import unittest

from phase_binding443e import Key, Receipt
from phase_reply444 import Envelope, NextLookup, live_at_use
from phase_retirement442b import ConsistentRetirement
from phase_short_memory424 import ShortMemory


class ServiceReply(unittest.TestCase):
    def setUp(self):
        self.k = Key('local',7,3)
        self.r = Envelope(10,Receipt(self.k,True,4,50))
        self.h = (('D',200),('G',200),('C',None))
        model = ConsistentRetirement(ShortMemory(3,{(self.h,'G'):2}),())
        self.x = NextLookup(model)
        self.x.begin(10)

    def test_revision_and_delivery(self):
        for rev in (0,-1,None,True):
            self.assertIsNone(live_at_use(10,self.k,self.r,40,60,90,rev))
        self.assertIsNone(live_at_use(10,self.k,self.r,40,60,59,4))
        self.assertIsNone(live_at_use(11,self.k,self.r,40,60,90,4))
        self.assertIs(live_at_use(10,self.k,self.r,40,60,90,4),True)
        self.assertIs(live_at_use(10,self.k,self.r,40,60,90,5),False)

    def test_delayed(self):
        self.x.completed(10,self.h,False,self.k,40,60)
        self.assertEqual(self.x.issue(10,4),(3,None))
        self.x.attach(10,self.r,70)
        self.assertEqual(self.x.issue(10,4),(2,True))
        self.assertEqual(self.x.issue(10,6),(3,False))
        with self.assertRaises(ValueError):
            self.x.attach(10,self.r,71)

    def test_contradiction(self):
        self.x.completed(10,self.h,True,self.k,40,60,self.r)
        self.assertEqual(self.x.issue(10,4),(3,True))

    def test_stopped(self):
        self.x.completed(10,self.h,False,self.k,40,60,self.r)
        self.x.end(10)
        with self.assertRaises(ValueError):
            self.x.issue(10,4)
        with self.assertRaises(ValueError):
            self.x.begin(10)
        self.x.begin(11)
        with self.assertRaises(ValueError):
            self.x.attach(10,self.r,65)
        self.assertEqual(self.x.issue(11,4),(63,None))

    def test_wrong_operation(self):
        k = Key('local',7,4)
        self.x.completed(10,self.h,False,k,40,60,self.r)
        self.assertEqual(self.x.issue(10,4),(3,None))
        with self.assertRaises(ValueError):
            self.x.completed(10,self.h,False,self.k,40,60,self.r)

    def test_missing_current_revision(self):
        self.x.completed(10,self.h,False,self.k,40,60,self.r)
        self.assertEqual(self.x.issue(10,None),(3,None))
