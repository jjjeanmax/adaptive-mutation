import unittest

from phase_request_partial371 import partial_use


class PartialUseTests(unittest.TestCase):
    def test_bad_scope(self):
        for other in (b'y',None,bytearray(b'x')):
            self.assertEqual(partial_use(b'x',(other,(2,0),(1,0))),9)
        with self.assertRaises(ValueError):
            partial_use(b'',None)
        with self.assertRaises(ValueError):
            partial_use(b'x',(b'x',))

    def test_missing_and_cancellation(self):
        for outcome in ((2,0),(1,1),(3,0),(0,0),None):
            self.assertEqual(partial_use(b'x',(b'x',(2,0),outcome)),9)
        self.assertEqual(partial_use(b'x',None),9)

    def test_two_transitions(self):
        for q,new in [(0,(1,0)),(3,(2,1))]:
            self.assertEqual(partial_use(b'x',(b'x',(2,0),new)),1<<q)
