import unittest

from phase_support449 import Support


class SupportTest(unittest.TestCase):
    def test_internal_suffix(self):
        line = [("C",200), ("G",200), ("O",401), ("O",401), ("O",200)]
        x = Support([line])
        self.assertEqual(x.issue(line[:4],"O",4,1),(4,4,4))
        self.assertEqual(x.issue(line[1:4],"O",4,1),(4,4,1))
        self.assertEqual(x.issue(line[:4],"O",63,1),(1,1,1))

    def test_no_current_code_or_class(self):
        x = Support([[("G",200,2),("O",401,1)]])
        y = Support([[("G",200,0),("O",200,5)]])
        self.assertEqual(x.strict,y.strict)
        self.assertEqual(x.issue([("G",200,False)],"O",1,4),(1,1,1))
        self.assertEqual(x.issue([("G",None,False)],"O",1,4),(1,4,4))
        with self.assertRaises(ValueError):
            Support([])
        with self.assertRaises(ValueError):
            x.issue([],"G",0,3)
