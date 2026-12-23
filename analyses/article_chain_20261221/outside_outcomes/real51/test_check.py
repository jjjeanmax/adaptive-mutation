import json
from unittest import TestCase

from check import ROOT, bars, bounds, recount


class AlarmTests(TestCase):
    def setUp(self):
        self.data = json.loads((ROOT/'bins.json').read_bytes())

    def test_scopes_and_time(self):
        result = recount(self.data)
        self.assertEqual(result['alarm_minutes'], [47, 73])
        self.assertEqual(result['pause_minutes'], 67)
        self.assertEqual(result['signups']['totals'], [34, 65])
        self.assertEqual(result['errors']['totals'], [7, 23])
        self.assertEqual(self.data['first_address']['response_groups'], [1039, 643, 289, 242, 33])

    def test_straddling_minutes(self):
        s = recount(self.data)['signups']['before']
        self.assertEqual(s['05:40'], [[0, 6], [1, 8]])
        self.assertEqual(s['06:06'], [[6, 11], [8, 9]])

    def test_exact_cutoff_does_not_count_next_bin(self):
        self.assertEqual(bounds([['05:35', 5, 1], ['05:40', 0, 2]],5,'05:40'),
                         [[5, 5], [1, 1]])
        self.assertEqual(recount(self.data)['errors']['before']['06:06'], [[5, 5], [3, 3]])

    def test_reject_duplicate_bin(self):
        self.data['signups'].append(self.data['signups'][-1])
        with self.assertRaises(ValueError):
            recount(self.data)

    def test_reject_incomplete_response_groups(self):
        self.data['first_address']['response_groups'].pop()
        with self.assertRaises(ValueError):
            recount(self.data)

    def test_reject_inferred_fractional_count(self):
        frame = ('<text class="c-axis" x="0" y="0">05:00</text>'
                 '<text class="c-axis" x="10" y="0">05:05</text>'
                 '<text class="c-axis" x="0" y="10">0</text>'
                 '<text class="c-axis" x="0" y="0">5</text>'
                 '<rect class="a" x="2" width="6" height="4"></rect>')
        self.assertEqual(bars(frame,5,('a','b')), [['05:00', 2, 0]])
        with self.assertRaises(ValueError):
            bars(frame.replace('height="4"', 'height="5"'),5,('a','b'))
