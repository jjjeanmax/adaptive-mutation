import unittest

from phase_request_conditional_refinement import refine


class ConditionalRefinementTest(unittest.TestCase):
    def test_allowed_and_routine(self):
        self.assertEqual(refine(25, (8,16), 0), 9)
        self.assertEqual(refine(25, (8,16), 1, retain_routine=False), 16)
        self.assertEqual(refine(25, (16,8), 0), 17)
        self.assertEqual(refine(25, (16,1), 1), 1)

    def test_missing_and_conflict(self):
        for proposal in (0, 2, 4, 9, 24, 32, 63):
            self.assertEqual(refine(25, (proposal,8), 0), 25)
        self.assertEqual(refine(25, (8,1), None), 25)

    def test_every_mask(self):
        for old in range(1,64):
            for new in range(64):
                for keep in (True,False):
                    ans = refine(old,(0,new),1,retain_routine=keep)
                    self.assertGreater(ans,0)
                    self.assertEqual(ans & old, ans)
                    if keep:
                        self.assertEqual(ans & 1, old & 1)
                    if old == 63 or old.bit_count() == 1 or new.bit_count() != 1:
                        self.assertEqual(old,ans)

    def test_types(self):
        for args in ((True,(1,1),0),(0,(1,1),0),(64,(1,1),0),
                     (1,[1,1],1),(1,(1,),1),(1,(1,64),0),
                     (1,(True,1),1),(1,(1,1),False),(1,(1,1),2)):
            with self.assertRaises(ValueError):
                refine(*args)
