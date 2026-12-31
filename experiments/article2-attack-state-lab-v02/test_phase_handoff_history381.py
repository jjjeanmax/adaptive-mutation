import unittest

from phase_handoff_history381 import HandoffHistory, windows
from phase_context_history381 import NEW, SAME, UNKNOWN


class HandoffTest(unittest.TestCase):
    def setUp(self):
        self.past = [(1,[('a',[1,2,3,4]),('b',[9,3,4])])]
        self.h = HandoffHistory(self.past,2)
        self.s = {k:k for k in 'abcdef'}
        self.s['z'] = 'b'

    def test_common_change_and_order(self):
        changed = [(k,[1,7,3,4]) for k in 'abc']
        self.assertEqual(self.h.evaluate(2,changed,self.s)['a'], (NEW,NEW,NEW))
        self.assertEqual(self.h.evaluate(2,changed,self.s,omitted=windows((1,7,3),2))['a'],
                         (SAME,SAME,SAME))
        self.assertEqual(self.h.evaluate(2,[('a',[1,2,3,4])],self.s)['a'],(SAME,)*3)
        with self.assertRaises(ValueError):
            self.h.evaluate(1,changed,self.s)
        self.assertFalse(self.h.automatic_defender_action_authorized)

    def test_two_does_not_imply_majority(self):
        changed = [(k,[1,7,3,4]) for k in 'abc']
        same = [(k,[1,2,3,4]) for k in 'def']
        first = self.h.evaluate(2,changed+same,self.s)
        self.assertEqual(first['a'], (NEW,UNKNOWN,NEW))
        split = self.h.evaluate(2,changed+same+[('z',[9,3,4])],self.s)
        self.assertEqual(split['a'],(NEW,UNKNOWN,UNKNOWN))

    def test_different_links_never_add_up(self):
        rows = [('a',[1,7,3,4]),('b',[1,7,4]),('c',[3,7,3,4])]
        self.assertEqual(self.h.evaluate(2,rows,self.s)['a'],(NEW,UNKNOWN,UNKNOWN))

    def test_mixed_and_short(self):
        empty = HandoffHistory([],2)
        self.assertEqual(empty.evaluate(2,[('a',[9,3])],self.s)['a'],(UNKNOWN,)*3)
        h = HandoffHistory(self.past,3)
        self.assertEqual(h.evaluate(2,[('b',[3,3,4])],self.s)['b'],(UNKNOWN,)*3)
        self.assertEqual(h.evaluate(2,[('b',[3,3,4]),('b',[8,9,10])],self.s)['b'],(UNKNOWN,)*3)
        with self.assertRaises(ValueError):
            HandoffHistory([],True)
