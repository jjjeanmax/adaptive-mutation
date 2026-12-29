from unittest import TestCase
from phase_lane_support import evidence, restrict


class SupportTests(TestCase):
    def test_silence(self):
        for code in (1,3):
            self.assertEqual(restrict(code,evidence([],{},0),bound=True),6)

    def test_one_repeated_success(self):
        edges={(0,0):(0,18,0,10),(0,1):(0,18,0,21)}
        f=evidence([(11,200),(22,200)],edges,0)
        self.assertEqual(f,(False,False))
        self.assertEqual([restrict(i,f,bound=True) for i in range(7)],[0,6,2,6,4,5,6])

    def test_another_client_not_evidence(self):
        self.assertEqual(evidence([(11,200)],{(1,0):(1,2,0,10)},0),(False,False))

    def test_separate_requirements(self):
        self.assertEqual(evidence([(9,403)],{(0,0):(0,44)},0),(True,False))
        self.assertEqual(evidence([(9,200)],{(0,0):(1,44)},0),(False,True))

    def test_two_successful_objects(self):
        f=evidence([(9,200),(12,200)],{(1,0):(0,11),(1,1):(0,19)},1)
        self.assertEqual(f,(True,True))
        self.assertEqual(restrict(3,f,bound=True),3)
        self.assertEqual(restrict(0,f,bound=False),6)

    def test_bad_input(self):
        with self.assertRaises(ValueError):
            restrict(1,(True,3),bound=True)
        with self.assertRaises(ValueError):
            restrict(10,(True,True),bound=True)
