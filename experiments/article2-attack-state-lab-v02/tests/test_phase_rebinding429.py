from itertools import product
import unittest

from phase_rebinding429 import Rebinding

V=(1,'B')
W=(0,'A')


class RebindingTest(unittest.TestCase):
    def test_decisions(self):
        for code,mask,active,d in product((409,None,200),range(1,64),(True,False),(True,False)):
            p=Rebinding()
            p.completed(0,'B' if active else 'A',mask,code,d,V,V)
            direct,via,context,version,safe,incident=p.pause(V)
            visible=d and code==409
            conflict=visible or (d and code is None and not active)
            self.assertEqual((direct,via),(2 if visible else None,2 if visible and mask!=1 else None))
            self.assertEqual(context,2 if conflict and mask!=1 else None)
            self.assertEqual(version,2 if conflict and mask!=1 and not active else None)
            self.assertEqual(safe,3 if context else None)
            self.assertEqual(incident,2 if conflict and mask%2==0 else None)
            self.assertFalse(any(p.pause(V)))

    def test_change_during_or_after_call(self):
        for x,y,z in ((W,V,V),(W,W,V),(None,V,V),(V,None,V),(V,V,None)):
            p=Rebinding()
            p.completed(0,'A',8,None,True,x,y)
            self.assertFalse(any(p.pause(z)))

    def test_later_call_takes_precedence(self):
        p=Rebinding()
        p.completed(0,'A',2,409,True,V,V)
        p.completed(1,'registry',1,200,True,V,V)
        self.assertFalse(any(p.pause(V)))

    def test_order_and_lifetime(self):
        for wrong in ((1,'A'),W,(-1,'A'),(True,'B'),(1,'registry'),(1,'')):
            p=Rebinding()
            p.completed(0,'A',3,None,True,V,V)
            with self.assertRaises(ValueError):
                p.pause(wrong)
            with self.assertRaises(ValueError):
                p.pause(V)
        for n in (False,-1,1):
            with self.assertRaises(ValueError):
                Rebinding().completed(n,'A',3,None,True,V,V)
        p=Rebinding()
        p.close()
        with self.assertRaises(ValueError):
            p.completed(0,'A',3,None,True,V,V)
