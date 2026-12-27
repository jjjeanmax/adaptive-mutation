from unittest import TestCase

from phase_request_supported import Supported


class SupportedTests(TestCase):
    def test_require_distinct_families(self):
        support = Supported([('a',1,1)]*8+[('b',2,1),('c',2,1)])
        self.assertEqual(support.choose(1,3,2),(2,3))
        self.assertEqual(support.choose(2,3,2),(2,2))
        self.assertEqual(support.choose(3,3,2),(2,3))

    def test_do_not_suppress_compatible_truth(self):
        table = Supported([('a',1,1),('b',1,1),('m',1,2)])
        self.assertEqual(table.choose(1,7,2),(2,7))
        self.assertEqual(table.choose(1,3,2),(2,2))

    def test_only_singletons_from_previous_set(self):
        s = Supported([])
        for b,p in ((1,2),(7,6),(3,0),(3,8),(3,True)):
            self.assertEqual(s.choose(None,b,p),(b,b))
        self.assertEqual(s.choose(None,0,4),(63,63))
        self.assertRaises(ValueError,Supported,[('a',1,6)])
