"""Small artificial histories and internal identities of the saved 240 replay."""
import json
from types import SimpleNamespace
import unittest

import first240 as f


class FirstRequest(unittest.TestCase):
    def test_boundary_and_later_episode(self):
        refs = [(3,), (3,), (5,), (8,)]
        event = SimpleNamespace(start=3,calls=(0,1,2))
        tried = f.select(refs,['before','after','apart','apart'],event,(0,1,2,3))
        self.assertEqual(f.earliest(refs,tried['inclusive']),(0,1))
        self.assertEqual(tried['same_ordered'],(1,2))
        self.assertEqual(tried['same_strict'],(2,))
        self.assertEqual(tried['interior'],(2,3))
        event.calls = (0,)
        tried = f.select(refs,['before'],event,(0,3))
        self.assertEqual(tried['interior'],(3,))
        self.assertEqual(tried['same_strict'],())
        self.assertEqual(tried['same_ordered'],())

    def test_deadline_is_open_and_return_must_be_later(self):
        w = f.h.WINDOW
        self.assertEqual(f.timing([(w,w+1)],(0,),0),(False,False))
        self.assertEqual(f.timing([(w-1,w)],(0,),0),(True,True))
        self.assertEqual(f.timing([(3,4),(3,3)],(0,1),2),(True,False))
        with self.assertRaises(ValueError):
            f.timing([(3,4)],(0,),4)

    def test_no_selection_between_tied_calls(self):
        r = f.score([4,6],2,True,True)
        self.assertEqual((r['correct'],r['all_correct'],r['any_excluded']),(1,0,0))
        r = f.score([4,1],2,True,True)
        self.assertEqual((r['all_correct'],r['any_excluded'],r['all_slack']),(0,1,0))
        r = f.score([63],2,True,False)
        self.assertEqual((r['correct'],r['unknown'],r['excluded']),(0,1,0))

    def test_replay_controls(self):
        saved = json.loads(f.DEST.read_bytes())
        self.assertIsNone(saved['independent_owner'])
        self.assertIsNone(saved['original_timeliness'])
        self.assertIsNone(saved['corporate'])
        self.assertEqual(saved['changes']['after_edge'],85)
        self.assertEqual(saved['changes']['overlap_first'],8)
        views = saved['results']
        for view in f.VIEWS:
            totals = views[view]['totals']
            self.assertEqual(totals['n']+totals['missing'],108)
            for mode in f.MODES:
                stats = views[view+'/'+mode]
                self.assertEqual(stats['totals']['n'],totals['n'])
                for row in stats['phases']:
                    for name in f.ARMS:
                        self.assertLessEqual(row.get(name+'_correct',0)+row.get(name+'_excluded',0),
                                             row.get('n',0))
                        self.assertLessEqual(row.get(name+'_all_correct',0),row.get(name+'_correct',0))
        self.assertEqual(views['interior']['totals']['other_episode'],3)
        self.assertEqual(views['inclusive']['totals']['old_first'],96)
        self.assertEqual(views['same_strict']['totals']['slack'],10)
        self.assertEqual(views['same_strict']['phases'][0]['missing'],17)
        self.assertEqual(views['same_strict']['phases'][4]['missing'],1)
        for mode in f.MODES:
            control = saved['controls'][mode]
            self.assertEqual(control['unconfirmed'],160)
            self.assertEqual(control['absent_all'],160)
            self.assertEqual(views['interior/'+mode]['totals']['absent239_correct'],34)


if __name__ == '__main__':
    unittest.main()
