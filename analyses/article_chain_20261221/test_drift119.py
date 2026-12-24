from collections import Counter
import unittest

from drift119 import account, endpoint, DUE


def counts(call):
    c=Counter()
    account(c,[0,9,15],[3,5,0],17,call)
    return c


class Drift(unittest.TestCase):
    def test_correct_when_requested(self):
        c=counts((15,15,5))
        self.assertEqual((c['obsolete'],c['routine_obsolete_q5']),(1,1))
        self.assertEqual(counts((16,16,5))['same_interval'],1)
        self.assertEqual(counts((8,10,5))['already_wrong'],1)

    def test_unavailable_or_correct(self):
        self.assertEqual(counts(None)['absent'],1)
        self.assertEqual(counts((5,12,6))['uncertain'],1)
        self.assertEqual(counts((16,17,0))['correct'],1)
        with self.assertRaises(ValueError):
            counts((16,18,0))

    def test_endpoints(self):
        a,b,c=(2,4,0),(7,9,6),(5,10,3)
        self.assertEqual(list(endpoint([a,b,c],[4,5,9,10,11,7+DUE])),
                         [None,a,a,b,b,None])


if __name__=='__main__':
    unittest.main()
