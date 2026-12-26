import unittest

import window174 as w


def item(at=200,stop=500,present=1):
    return [0,100,at,at,stop,0,0,stop,0,0,63,present]


class Window(unittest.TestCase):
    def test_strictly_inside(self):
        for bound,reason in ((0,'closed'),(100,'closed'),(200,'one_step'),(300,'delivered')):
            v = w.bounds(item(),bound,600)
            self.assertEqual(v[reason],1)
            self.assertEqual(v['primary_possible'],int(bound==300))
            self.assertEqual(v['alternative_possible'],1)

    def test_distinguish_tie_from_absence(self):
        for at,expected in ((100,'sampling'),(200,'absent'),(500,'sampling')):
            v = w.bounds(item(at=at,present=0),600,400)
            self.assertEqual(v['primary_possible'],1)
            self.assertEqual(v[expected],1)

    def test_row_time_is_also_strict(self):
        self.assertEqual(w.bounds(item(stop=200),300,400)['self_possible'],0)
        self.assertEqual(w.bounds(item(stop=300),300,400)['self_possible'],1)

    def test_validate_grid_and_order(self):
        for row in (item(201),item(0),item(600),item(present=2)):
            with self.assertRaises(ValueError):
                w.bounds(row,300,400)

    def test_entire_published_clock_trace(self):
        doc = w.report()
        self.assertEqual(doc,w.s.read('window174'))
        self.assertIsNone(doc['corporate_validation'])
        cells = [x['bounds'] for x in doc['rows'].values()]
        self.assertEqual(len(cells),18)
        self.assertTrue(all(x['positive']<x['needed']==4871 for x in cells))
        self.assertEqual(max(x['either_possible'] for x in cells),4209)
        self.assertEqual(max(x['primary_possible'] for x in cells),3354)
        self.assertEqual(max(x['positive'] for x in cells),3690)
        main = doc['rows']['single/256/simultaneous']
        self.assertEqual(main['bounds']['first_closed'],2487)
        self.assertEqual(main['bounds']['primary_possible'],3339)
        self.assertEqual(main['classification']['missing_only']['wrong_or_ambiguous'],377)


if __name__ == '__main__':
    unittest.main()
