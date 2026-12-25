"""Small invented examples. No archive or external model needed."""
import unittest
import edge142 as e


class TransitionSensitivity(unittest.TestCase):
    def test_one_transition_for_both_calls(self):
        group = [(0,1,2,False,False,True),(0,1,1,False,False,True)]
        self.assertEqual([r[1] for r in e.cuts(group,None)],[1,0,1])
        r = e.describe((10,9,0,2,1,9),[group],None)
        # Reordering the calls would incorrectly allow 11/12.
        self.assertEqual(r['counts']['right'],[9,10])
        self.assertEqual(r['counts']['excluded'],[1,2])
        self.assertEqual(r['counts']['paired1'],[1,1])
        self.assertEqual(r['counts']['paired256'],[9,10])

    def test_denominator_follows_its_own_numerator(self):
        group = [(0,1,2,False,False,True)]
        r = e.describe((9,7,0,2,1,6),[group],1)
        self.assertEqual(r['counts']['n'],[9,10])
        self.assertEqual(r['rates']['right'],['7/9','4/5'])
        self.assertEqual(r['gates']['right'],dict(primary=True,previous=False,
                                                    any_cut=True,every_cut=False))
        self.assertFalse(r['gates']['paired256']['any_cut'])
        self.assertEqual(r['rates']['slack_right'],['1/5','2/9'])

    def test_joint_gate_cannot_mix_different_cuts(self):
        # Primary is 12/15 with one exclusion. Only the last cut removes
        # that exclusion, leaving 7/9 correct.
        group = [(0,1,2,False,False,True)]*5+[(0,1,1,False,False,True)]
        r = e.describe((9,7,0,0,0,7),[group],1)
        self.assertEqual(r['rates']['right'][1],'4/5')
        self.assertEqual(r['rates']['excluded'][0],'0')
        self.assertFalse(r['gates']['right']['any_cut'])

    def test_inclusive_gates_and_strict_clocks(self):
        self.assertTrue(e.passes((20,16,1,0,10,16),1))
        self.assertFalse(e.passes((20,16,2,0,10,16),1))
        self.assertFalse(e.passes(e.ZERO,1))
        self.assertTrue(e.timing((10,9,11)))
        self.assertFalse(e.timing((10,10,11)))
        self.assertFalse(e.timing((12,10,10)))
        self.assertFalse(e.timing((e.LIMIT+1,e.LIMIT,e.LIMIT+1)))

    def test_unknown_is_not_an_exclusion_and_empty_is_not_success(self):
        self.assertEqual(e.contribution(0,3,True,True,True),(1,0,0,0,0,0))
        self.assertEqual(e.contribution(2,3,True,True,True),(1,0,1,0,0,0))
        with self.assertRaises(ValueError):
            e.describe(e.ZERO,[],0)
