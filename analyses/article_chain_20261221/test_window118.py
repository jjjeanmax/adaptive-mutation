import unittest
from collections import Counter
import window118 as w


class WindowTest(unittest.TestCase):
    def test_equal_deadline(self):
        for i,k in enumerate(('seen','issued','received')):
            msg=dict(i=1,early=[3],seen=1,issued=2,received=3)
            row=dict(role=3,begin=0,blocks=[None]*3+[dict(computed=i+1)],reads=[msg])
            self.assertEqual(w.stage(row),'late_'+k)

    def test_budget_is_shared(self):
        group=Counter({0:30,3:15,5:15})
        for budget,gain in ((14,0),(15,30),(27,30)):
            got=w.ceiling([group]*6,budget)
            self.assertEqual(got['cap_5pct'],gain)
            self.assertEqual(got['best_forced'],180)

    def test_no_overconfident_extension(self):
        with self.assertRaises(ValueError):
            w.ceiling([Counter({0:27,3:27})],27)

    def test_replay(self):
        data=w.calculate()
        self.assertEqual(data['ceiling']['cap_5pct'],390)
        self.assertEqual(data['ceiling']['best_forced'],900)
        self.assertEqual(data['ceiling']['fixed'],360)
        self.assertEqual(sum(data['counts']['all'].values()),1620)
        self.assertEqual(data['counts']['0']['timely'],0)
        self.assertEqual(data['baseline']['same_sets'],5400)
        self.assertEqual(data['baseline']['static_calls_excluded'],360)
        self.assertEqual(data['baseline']['static_wrong_singleton'],480)


if __name__ == '__main__':
    unittest.main()
