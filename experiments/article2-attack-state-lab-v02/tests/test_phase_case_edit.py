"""Compare the four-count implementation against edits to individual records."""
from itertools import product
import unittest

from phase_case_edit import robust_case


def oracle(counts, known, minimum):
    rows = [(i < 2, i % 2 == 0) for i in range(4) for _ in range(counts[i])]
    def decide(items):
        linked = [y for same,y in items if same]
        active = linked if len(linked)>=minimum else [y for _,y in items]
        if not active:
            return 3
        if sum(active)*20 >= 19*len(active):
            return 2
        if sum(active)*20 <= len(active):
            return 1
        return 3
    mask = decide(rows)
    for i,(same,y) in enumerate(rows):
        others = rows[:i]+rows[i+1:]
        mask |= decide(others) | decide(others+[(same,not y)])
    for same in ((True,False) if known else (False,)):
        for y in (False, True):
            mask |= decide(rows+[(same,y)])
    return mask


def apply(frame, known=True, m=1):
    return robust_case(frame,known=known,minimum=m,complete=True)


class SwitchTests(unittest.TestCase):
    def test_edit_by_edit(self):
        for frame in product(range(4),repeat=4):
            for m in (1,2,3,4,20):
                for known in (True,False):
                    if known or not sum(frame[:2]):
                        self.assertEqual(apply(frame,known,m),oracle(frame,known,m))

    def test_minimum_and_class_boundaries(self):
        for linked,total in product((0,1,18,19,20,21,39,40,41),repeat=2):
            for u,v in product((0,1,2),repeat=2):
                counts=(linked,u,total,v)
                for frame in (counts,counts[::-1]):
                    for m in (1,20):
                        self.assertEqual(apply(frame,True,m),oracle(frame,True,m))

    def test_single_delayed_match_can_reverse(self):
        self.assertEqual(apply((0,0,20,0)),3)
        self.assertEqual(apply((0,0,20,0),False),2)
        self.assertEqual(apply((0,0,20,0),True,20),2)
        self.assertEqual(apply((20,0,0,500),True,20),3)
        self.assertEqual(apply((21,0,0,500),True,20),2)
        self.assertEqual(apply((0,0,0,0)),3)

    def test_unreliable_input(self):
        for frame in ((20,0,-1,0),(20,False,0,0),(20,0,0),[20,0,0,0],None):
            self.assertEqual(apply(frame),3)
        self.assertEqual(apply((20,0,0,0),False),3)
        self.assertEqual(apply((20,0,0,0),True,0),3)
        self.assertEqual(robust_case((20,0,0,0),known=True,minimum=1,complete=1),3)
