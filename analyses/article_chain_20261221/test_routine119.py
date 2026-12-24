import unittest

from routine119 import DUE, classify


class ReturnToRoutine(unittest.TestCase):
    def test_bounds(self):
        for row in ((10,11,0,0,True),(12,10+DUE+1,0,0,True),(12,20,0,0,True)):
            v=classify(10,20,3,[row])
            self.assertEqual(v['type_no_reply'],1)
        self.assertEqual(classify(10,11+DUE,3,[(11,10+DUE,0,0,False)])['hit'],1)
        self.assertEqual(classify(10,11+DUE,3,[(11,11+DUE,0,0,True)])['no_candidate'],1)

    def test_disagree(self):
        old=(11,12,3,3,False)
        unknown=(12,13,6,0,True)
        other=(14,15,2,2,True)
        self.assertEqual(classify(10,100,3,[old])['miss_no_new'],1)
        self.assertEqual(classify(10,100,3,[unknown])['type_all_unknown'],1)
        self.assertEqual(classify(10,100,3,[old,unknown])['type_only_previous_or_unknown'],1)
        self.assertEqual(classify(10,100,3,[old,other])['type_other_error'],1)
        self.assertEqual(classify(10,100,3,[old,other])['miss_fresh_no_winner'],1)
        self.assertEqual(classify(10,100,3,[old,other,unknown])['miss_fresh_winner'],1)

    def test_requires_winner(self):
        with self.assertRaises(ValueError):
            classify(10,20,3,[(13,14,0,5,True)])


if __name__=='__main__':
    unittest.main()
