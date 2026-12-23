import json
import unittest
from datetime import timedelta

from audit58 import HERE, audit, utc, visible_title


class ExternalDisclosure(unittest.TestCase):
    def setUp(self):
        self.data = json.loads((HERE/'anchors.json').read_bytes())

    def test_exact_counts(self):
        self.assertEqual(audit(self.data), json.loads((HERE/'result.json').read_bytes()))

    def test_strict_prefix(self):
        g = self.data['github']
        t = utc(g['edits'][0][1])
        history = [(utc(g['created']), g['edits'][0][2]), (t, g['edits'][0][3])]
        self.assertFalse(visible_title(history, t)[1])
        self.assertTrue(visible_title(history, t + timedelta(seconds=1))[1])

    def test_later_title_at_creation(self):
        g = self.data['github']
        g['edits'][0][2] = g['final']
        with self.assertRaises(ValueError):
            audit(self.data)

    def test_wrong_report_time(self):
        self.data['divd']['marks'][3] = '2026-09-21T19:43:10Z'
        with self.assertRaises(ValueError):
            audit(self.data)

    def test_missing_row(self):
        self.data['divd']['selected'].pop()
        with self.assertRaises(ValueError):
            audit(self.data)
