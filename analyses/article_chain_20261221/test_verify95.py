"""Only arrived events can support a change before a passive cut."""
from pathlib import Path
import sys
import unittest

sys.path.insert(0,str(Path(__file__).resolve().parent))
from verify95 import stale_rows, START, STEP


class Boundaries(unittest.TestCase):
    def examine(self, when, arrival, at, now=2):
        log = [[1,6,6,6,-1,-1,-1,-1,-1,-1] for _ in range(477)]
        log[1] = [3,now,6,1,-1,-1,-1,1,900000,90000]
        return stale_rows(log, [0,at], [1,2], [dict(occurred_s=when,received_s=arrival)])

    def test_receipt_at_cut_excluded(self):
        c = self.examine(.226,.250,START+25_000_000)
        self.assertEqual((c['stale'], c['no_new_event'], c['now_right']), (1,1,1))

    def test_source_before_change(self):
        c = self.examine(.224,.226,START+25_000_000,6)
        self.assertEqual(c['no_new_event_unknown'],1)

    def test_source_exactly_at_change(self):
        c = self.examine(.225,.226,START+25_000_000,1)
        self.assertEqual(c['event_seen_same_wrong'],1)

    def test_change_at_cut_or_delivery(self):
        for lag in (0,1,3):
            c = self.examine(.225,.226,START+STEP+lag,6)
            self.assertEqual(c['at_or_after_observation_cut'],1)

    def test_change_after_delivery(self):
        self.assertFalse(self.examine(.225,.226, START+STEP+4))


if __name__ == '__main__':
    unittest.main()
