import unittest

from phase_request_competing import WIDTH
from phase_request_support import TrainingSupport


class SupportTest(unittest.TestCase):
    def setUp(self):
        self.x, self.y, self.z = [(i,)*WIDTH for i in range(3)]
        self.index = TrainingSupport([(self.x,self.y,3),(self.x,self.z,0)])

    def test_exact_and_own(self):
        x,y,z = self.x,self.y,self.z
        self.assertEqual(self.index.estimate(25,(8,1),0,[(x,y)]),(8,8,25,8))
        self.assertEqual(self.index.estimate(25,(1,8),1,[(y,x)]),(8,8,25,8))
        self.assertEqual(self.index.estimate(25,(8,1),0,[(x,y),(x,z)]),(25,8,25,8))
        self.assertEqual(self.index.estimate(25,(8,1),0,[(x,None)]),(25,25,25,8))

    def test_any_unseen_alternative(self):
        for omitted in ((self.y,self.x),(None,self.x)):
            for states in [[omitted],[(self.x,self.y),omitted],[omitted,(self.x,self.y)],[]]:
                self.assertEqual(self.index.estimate(25,(8,1),0,states),(25,)*4)
        self.assertEqual(self.index.estimate(25,(8,1),None,[(self.x,self.y)]),(25,)*4)

    def test_training_conflict(self):
        x,y = self.x,self.y
        mixed = TrainingSupport([(x,y,3),(x,y,0)])
        self.assertEqual(mixed.estimate(25,(8,1),0,[(x,y)]),(25,8,25,8))
        self.assertEqual(mixed.estimate(25,(8,1),0,[(x,y),(x,None)]),(25,25,25,8))
        self.assertEqual(TrainingSupport([]).estimate(25,(8,1),0,[(x,y)]),(25,)*4)

    def test_malformed(self):
        for sample in ((self.x,None,True),(None,None,0),(self.x,(),4),(self.x,None,6)):
            with self.assertRaises(ValueError):
                TrainingSupport([sample])
        with self.assertRaises(ValueError):
            self.index.estimate(25,(8,1),0,[(self.x,)])
        with self.assertRaises(TypeError):
            self.index.own[self.x] = 4
