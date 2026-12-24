"""Agreement cannot manufacture a different phase. Immediate choices ignore later calls."""
import itertools
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agreement94 import choices, passed, NAMES


class Agreement(unittest.TestCase):
    def test_all_call_sequences(self):
        for old, initial, now, joint in itertools.product(range(7), repeat=4):
            replies = dict(zip(NAMES, choices(old,initial,now,joint), strict=True))
            self.assertEqual(replies['instant'], (0,initial))
            self.assertEqual(replies['later'], (3,now))
            self.assertEqual(replies['survival'], (3,joint))
            self.assertEqual(replies['strict'], (3, joint if joint == now else 6))
            self.assertEqual(replies['veto'], (3, joint if now in (6,joint) else 6))
            for method in ('strict','veto'):
                self.assertEqual(replies['wait_'+method], (0,initial) if initial < 6 else replies[method])
            expected = (0,initial) if initial == old and initial < 6 else replies['veto']
            self.assertEqual(replies['repeat_veto'], expected)

    def test_unavailable_followup(self):
        output = choices(None, 6, 6, 6)
        self.assertTrue(all(call == 6 for _, call in output))

    def test_clock_denominators(self):
        c = dict(n=20,hit=16,wrong=1,use_n=19,use_hit=16,use_wrong=1)
        self.assertTrue(passed(c,''))
        self.assertFalse(passed(c,'use_'))
        self.assertFalse(passed(dict(n=0, hit=0, wrong=0),''))


if __name__ == '__main__':
    unittest.main()
