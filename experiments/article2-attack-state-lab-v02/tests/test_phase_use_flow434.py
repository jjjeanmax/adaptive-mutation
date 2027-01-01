from itertools import product
import unittest

from phase_use_flow434 import Intake


class UseFlow(unittest.TestCase):
    def setUp(self):
        self.x = Intake()
        self.key = ((17,19),1)
        self.x.bind(*self.key)
        self.tag = True,False,False
        self.mix = ((1,1),(1,-1))
        self.one = self.tag,self.mix,((1,1),(2,2))
        self.two = self.tag,self.mix,((1,-1),(2,-2))

    def test_cancellation(self):
        for mode,expected in [('structural',(8,8)),('linear',(8,1)),('probe',(8,1))]:
            self.assertTrue(self.x.consume(*self.key,(self.one,),mode=mode))
            self.assertEqual(self.x.answers(),expected)

    def test_different_outputs_do_not_cancel(self):
        self.x.consume(*self.key,((self.tag,self.mix,((1,-1),(-1,1))),))
        self.assertEqual(self.x.answers(),(1,8))

    def test_union(self):
        self.x.consume(*self.key,(self.one,self.two))
        self.assertEqual(self.x.answers(),(9,9))
        self.x.consume(*self.key,())
        self.assertEqual(self.x.answers(),(63,63))

    def test_old_generation(self):
        self.x.consume(*self.key,(self.one,))
        self.x.bind((17,19),2)
        self.assertFalse(self.x.consume(*self.key,(self.two,)))
        self.assertFalse(self.x.consume((19,17),2,(self.two,)))
        self.assertEqual(self.x.answers(),(63,63))
        with self.assertRaises(ValueError):
            self.x.bind((17,19),2)

    def test_invalid_inputs(self):
        for key in [((1,1),2),((1,True),2),((2,3),0)]:
            with self.assertRaises(ValueError):
                self.x.bind(*key)
        for packet in [(self.one,)*17, (None,), ((self.tag,self.mix,((1,),)),),
                       ((self.tag,((False,1),),((4,),)),),
                       ((self.tag,self.mix,((0,1025),)),), ((('1',0,0),self.mix,((1,2),)),)]:
            with self.assertRaises(ValueError):
                self.x.consume(*self.key,packet)
        self.assertEqual(self.x.answers(),(63,63))

    def test_direct_oracle(self):
        for a,b,c,d,e,f in product(range(-1,2), repeat=6):
            packet = ((self.tag,((a,b),(c,d)),((e,f),)),)
            def value(x,y):
                return e*(a*x+b*y)+f*(c*x+d*y)
            target = tuple(4 if value(*v)!=value(5,5) else 1 for v in [(6,5),(5,6)])
            for mode in ('linear','probe'):
                self.x.consume(*self.key,packet,mode=mode)
                self.assertEqual(self.x.answers(),target)
