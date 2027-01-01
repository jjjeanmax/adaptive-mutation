import unittest

from phase_lifecycle463b import Advice,warning


class LifecycleTests(unittest.TestCase):
    def test_terminal_uses_one_generation_only(self):
        a = Advice(1,(True,True,True),'terminal')
        for other in (0,2,True,None):
            self.assertFalse(any(a.read(other)))
            self.assertFalse(a.apply(other,'terminal'))
        self.assertTrue(all(a.read(1)))
        self.assertTrue(a.apply(1,'terminal'))
        self.assertFalse(a.apply(1,'terminal'))
        self.assertFalse(any(a.read(1)))

    def test_request_or_parent_does_not_end_obligation(self):
        a = Advice(3,(True,False,True),'terminal')
        for k in ('request','parent'):
            self.assertFalse(a.apply(3,k))
            self.assertEqual(a.read(3),(True,False,True))
            b = Advice(3,(True,False,True),k)
            self.assertTrue(b.apply(3,k))
        self.assertTrue(a.apply(3,'terminal'))

    def test_fixed_early_rule_can_remain_off(self):
        flags = warning(lambda h,o:1,(('G',200),('O',200),('C',200)))
        self.assertEqual(flags,(False,False,False))
        x = Advice(9,flags,'request')
        self.assertFalse(x.apply(9,'terminal'))
        with self.assertRaises(ValueError):
            x.apply(9,'phase0')
        with self.assertRaises(ValueError):
            Advice(3,(1,1,1),'terminal')


if __name__=='__main__':
    unittest.main()
