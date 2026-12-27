import json
from pathlib import Path
import unittest

import score229d as d


class ConfirmedSpanTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = json.loads((d.HERE / 'score229d.json').read_bytes())

    def test_exact_inputs(self):
        self.assertEqual(self.doc['script'], d.a.c.digest(Path(d.__file__)))
        self.assertEqual(self.doc['records'], d.LOCK)
        self.assertEqual(self.doc['prior'], d.previous.LOCK)
        self.assertIsNone(self.doc['original_delivery'])
        self.assertIsNone(self.doc['corporate'])

    def test_previous_method_and_gap(self):
        h = [('GET', t) for t in (3, 10, 25, 53)] + [('POST', 70)]
        self.assertEqual(d.span(h, 'POST', 115), (45, 50))
        self.assertEqual(d.span(h[1:], 'POST', 115), (45, 0))
        self.assertEqual(d.span(h, 'POST', 250000070), (250000000, 50))
        self.assertEqual(d.span(h, 'POST', 250000071), (0, 0))
        self.assertEqual(d.span(h, None, 115), (0, 0))
        self.assertEqual(d.expanded(16, 44, 50, 'mixed', (2, 2)), 16)
        self.assertEqual(d.expanded(16, 45, 50, 'mixed', (2, 2)), 49)
        self.assertEqual(d.expanded(16, 45, 0, 'mixed', (2, 2)), 16)

    def test_recovery_is_not_identification(self):
        for mode, saved in [('clean', 59), ('both_bursts', 58)]:
            delta = self.doc['deltas']
            self.assertEqual(delta[mode+'/q5']['saved'], 4)
            self.assertEqual(delta[mode+'/interior']['saved'], 0)
            self.assertEqual(delta[mode+'/all']['saved'] - delta[mode+'/all']['added'], 28)
            cases = self.doc['sensitivity']
            mix = cases[mode+'/mixed/fixed']
            self.assertEqual(mix['tied']['recovered'], saved)
            self.assertEqual(mix['interior']['recovered'], 0)
            self.assertEqual(mix['pass_before_time'], [0, 1, 2, 3, 5])
            self.assertEqual(cases[mode+'/absolute/fixed']['pass_before_time'], list(range(6)))
            self.assertNotEqual(cases[mode+'/absolute/half']['pass_before_time'], list(range(6)))

    def test_each_recorded_condition(self):
        for key, row in self.doc['stats'].items():
            if not key.endswith('/pace/common'):
                continue
            self.assertEqual(row['full_pass'], 0)
            self.assertEqual(row['all']['n'], 6088)
            self.assertEqual(row['all']['excluded'], 49 if key.startswith('clean/') else 55)
            if '/65536/' in key:
                self.assertEqual(row['passed'], [0, 1, 2, 3, 5])
                self.assertEqual(row['q4']['excluded'], 0)
                self.assertEqual(row['q4']['common'], 122 if key.startswith('clean/') else 120)
                self.assertLess(5*row['q4']['common'], 4*row['q4']['n'])

    def test_archive_has_terminal_gaps(self):
        data = json.loads((d.HERE/'closures229.json').read_bytes())
        self.assertFalse(data['completion_inferred_from_gap'])
        self.assertIsNone(data['phase_accuracy'])
        counts = data['total']['counts']
        timing = data['total']['timing']
        self.assertEqual(timing['gap_from_hidden_send']['under_250ms'] +
                         counts['no_later_sequence'], counts['tasks'])
        self.assertEqual(counts['no_later_sequence'], 18)
        self.assertEqual(timing['close_round_trip']['under_250ms'], counts['tasks'])
