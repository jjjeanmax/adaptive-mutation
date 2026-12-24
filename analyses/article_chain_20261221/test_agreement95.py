"""Agreement cannot manufacture a different phase. Immediate choices ignore later calls."""
import itertools
from pathlib import Path
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parent))
from agreement95 import choices, passed, NAMES


class Agreement(unittest.TestCase):
    def test_all_call_sequences(self):
        for old, initial, interval, now, small, full in itertools.product(range(7),repeat=6):
            choices_now = choices(old,initial,interval,now,small,full)
            replies = dict(zip(NAMES,choices_now,strict=True))
            first = (0,initial)
            self.assertEqual(replies['instant'],first)
            self.assertEqual(replies['later'],(1,now))
            self.assertEqual(replies['joint50'],(1,small))
            self.assertEqual(replies['onset'],(1,full))
            self.assertEqual(replies['strict'],(1,full if full==now else 6))
            for retry, late in zip(NAMES[5:9],NAMES[1:5],strict=True):
                self.assertEqual(replies[retry], first if initial<6 else replies[late])
            for key, prev in [('unstable',old),('uncertain_interval',interval)]:
                self.assertEqual(replies[key],first if initial == prev and initial<6 else (1,now))

    def test_no_followup_without_data(self):
        for _, call in choices(None,6,6,6,6,6):
            self.assertEqual(call,6)

    def test_clock_denominators(self):
        c = dict(n=20,hit=16,wrong=1,use_n=19,use_hit=16,use_wrong=1)
        self.assertTrue(passed(c,''))
        self.assertFalse(passed(c,'use_'))
        self.assertFalse(passed(dict(n=0, hit=0, wrong=0),''))


if __name__ == '__main__':
    unittest.main()
