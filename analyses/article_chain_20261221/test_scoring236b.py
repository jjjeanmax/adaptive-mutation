import unittest

from score236b import effects, Branches


class LaneEffects(unittest.TestCase):
    def test_correct_pair_without_false_precision(self):
        rows = [Branches(1,1,3)]*2
        refs = [(None,None,1)]*2
        for k,lost,saved,back in ((1,1,0,1),(2,0,1,1),(3,1,0,0)):
            out = effects(refs,[],[((0,1),[(1,0),(0,1)])],rows,k)
            for label in ('min','max'):
                self.assertEqual(out[label+'_saved_all'],saved)
                self.assertEqual(out[label+'_lost_all'],lost)
                self.assertEqual(out[label+'_back_all'],back)

    def test_do_not_collapse_owner_tie_in_normal_state(self):
        rows = [Branches(1,3,1)]
        out = effects([(None,None,0)],[],[((0,),[(1,),(0,)])],rows,2)
        self.assertEqual((out['min_lost_q0'],out['max_lost_q0']),(0,1))
        self.assertEqual((out['min_saved_all'],out['max_saved_all']),(0,1))

    def test_no_gain_on_unaffected_row(self):
        out = effects([(0,0,1)],[(0,0)],[],[Branches(1,1,1)],2)
        self.assertFalse(out)

    def test_forbid_removal_of_base_candidate(self):
        with self.assertRaises(ValueError):
            effects([(0,0,1)],[(0,0)],[],[Branches(3,1,3)],2)


if __name__ == '__main__':
    unittest.main()
