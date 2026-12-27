"""Regression checks for the sealed replay, distinct from real-time trials."""
from collections import Counter
import json
import unittest

import compare241 as c


def stored(name):
    return json.loads((c.HERE/name).read_bytes())


class ArchivedEvidence(unittest.TestCase):
    def test_denominators(self):
        saved = stored('compare241.json')
        self.assertEqual(saved['forecasts'], c.LOCK)
        self.assertEqual(len(saved['runs']), 16)
        for tag, group in saved['runs'].items():
            for run in group:
                run['phases'] = list(map(Counter, run['phases']))
            row = saved['summary'][tag]
            self.assertEqual(c.old.summarize(group), row)
            self.assertEqual(row['first']['observed'], 90)
            self.assertEqual(row['first']['changes'], 108)
            self.assertEqual(row['total']['n'], 6088)
            self.assertEqual(row['total']['pairs'], 524)
        for field in ('delivery', 'corporate', 'original_assignment'):
            self.assertIsNone(saved[field])

    def test_recovery_and_exclusion_cost(self):
        saved = stored('compare241.json')
        for mode, gain in [('clean', 1125), ('both_bursts', 1100)]:
            def data(arm):
                return saved['summary'][mode+'/'+arm]

            diff = saved['compared_to_loss'][mode+'/loss']
            self.assertEqual(sum(r.get('gained', 0) for r in diff), gain)
            self.assertEqual(sum(r.get('lost', 0) for r in diff), 0)
            self.assertEqual([r.get('exclusion_added', 0) for r in diff], [1,0,0,0,0,0])
            self.assertEqual(data('loss')['total'], data('both')['total'])
            self.assertEqual(data('loss')['total']['assigned'], 6088)
            self.assertEqual(data('missing')['total']['assigned'], 4872)
            self.assertEqual(data('partial')['total']['assigned'], 6088-65)
            self.assertEqual(data('loss')['linked_runs'], data('loss')['full'])
            self.assertEqual(len(data('loss')['linked_runs']), 4)
            self.assertEqual(data('missing')['linked_runs'], [])
            self.assertEqual(data('common')['total']['mismatch'], 0)
            self.assertEqual(data('all_wrong')['total']['mismatch'], 12)

    def test_blind_kit_reproduction(self):
        kit = stored('kitcheck241.json')
        self.assertEqual(kit['forecasts'], c.LOCK)
        self.assertTrue(kit['bundle_equal'])
        self.assertTrue(kit['masks_and_bindings_equal'])
        self.assertEqual(kit['decisions'], 97408)
        self.assertEqual(len(kit['tickets']), 16)
        for seal in kit['tickets'].values():
            self.assertEqual(seal['requests'], 6088)
            self.assertEqual(seal['clock'], 'replay')
        self.assertIsNone(kit['timely'])
        self.assertIsNone(kit['corporate'])
