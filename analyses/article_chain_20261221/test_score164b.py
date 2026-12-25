import unittest

import score164b as s
from test_score164 import event


class TestServer(unittest.TestCase):
    def test_sent_before_issue_after_decode(self):
        row = event()
        s.validate(([28,23,None,4,20,90,100],[row]),3,[8])
        for issued,decoded in ((22,23),(32,30),(25,19),(None,24)):
            with self.assertRaises(ValueError):
                s.validate(([issued,decoded,None,4,20,90,100],[row]),3,[8])

    def test_fixed_controls(self):
        row = event()
        with self.assertRaises(ValueError):
            s.validate(([28,23,None,4,20,90,100],[row]),2,[8])
        with self.assertRaises(ValueError):
            s.validate(([3,23,None,4,20,90,100],[row]),3,[8])
        with self.assertRaises(ValueError):
            s.validate(([3,23,None,4,20,90,100],[row]),2,[4])

    def test_no_published_field(self):
        with self.assertRaises(ValueError):
            s.validate(([28,23,29,4,20,90,100],[event()]),3,[8])

    def test_seal(self):
        self.assertEqual(sum(len(rows) for _,_,_,rows in s.measurements()),12176)
