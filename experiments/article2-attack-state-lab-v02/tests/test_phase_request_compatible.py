from unittest import TestCase
from phase_request_compatible import refine


class CompatibleTest(TestCase):
    def test_all_combinations(self):
        for a in range(1,64):
            for b in range(1,64):
                value = refine(a,b)
                self.assertEqual(value&a,value)
                self.assertEqual(refine(value,b),value)
                self.assertEqual(value,a&b if b in (1,2,4,8,16,32) and a&b else a)

    def test_contradiction(self):
        self.assertEqual(refine(9,32),9)
        self.assertEqual(refine(1,32),1)
        self.assertEqual(refine(63,32),32)

    def test_invalid(self):
        for v in (None,64,True,0,-1,'1',2.):
            for a,b in ((1,v),(v,8)):
                with self.assertRaises(ValueError):
                    refine(a,b)
