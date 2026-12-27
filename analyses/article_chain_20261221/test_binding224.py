"""Reproduce the assignment sensitivity and field audit without private inputs."""
import json
import unittest

import binding224 as x
import fields224 as k
from test_bounds135 import event, reply


class BindingTest(unittest.TestCase):
    def test_return_and_service_durations(self):
        timeline = x.clock.prepare(
            {0: event(.01, ms=.7), 1: event(.011, ms=.1)},
            [reply(.013, 'legit', ms=.3), reply(.014, 'agent', ms=2)])
        group, = x.blocks(timeline)
        self.assertTrue(x.viable(group, (0, 1), 0, 0))
        self.assertFalse(x.viable(group, (0, 1), 1, 0))
        self.assertTrue(x.viable(group, (0, 1), 1, 400000))
        self.assertTrue(x.viable(group, (1, 0), 2, 0))

    def test_ambiguity_can_be_immaterial(self):
        variants = [((0, 1), ((1, 0), (0, 1)))]
        self.assertEqual(x.decisive(variants, [2, 1], 11), [[11, 0, 1, 0, 1]])
        for masks in ([2, 2], [3, 3], [3, 1]):
            self.assertEqual(x.decisive(variants, masks, 11), [])

    def test_six_assumptions_same_disputed_blocks(self):
        data = json.loads(x.DEST.read_bytes())
        expected = data['focus']['order']['blocks']
        self.assertEqual((len(data['focus']), len(expected)), (6, 17))
        for rule, result in data['focus'].items():
            values = data['extrema'][rule][x.FOCUS]
            self.assertEqual(x.detail(values, expected), result)
            self.assertEqual((result['runs'], result['required']), (14, 2333))
            self.assertEqual((result['min_pass_facts'], result['min_fail_facts']), (9, 9))
            with self.assertRaises(ValueError):
                x.detail(values, expected[:-1])

    def test_shared_fields_do_not_include_times(self):
        a = event(.01)
        b = event(.02, ms=1)
        self.assertEqual(k.differences(a, b), ())
        self.assertEqual(k.differences(a, dict(b, path='other')), ('path',))

    def test_observed_schema_and_field_counts(self):
        data = json.loads(k.DEST.read_bytes())
        self.assertEqual(data['pairs'], sum(data['by_fields'].values()))
        self.assertEqual(data['by_fields']['identical'], 2)
        for key in k.KEYS:
            self.assertEqual(data['counts'].get(key, 0), sum(
                n for group, n in data['by_fields'].items() if key in group.split(',')))
        self.assertEqual(set(data['keys']['clients'][0]) & set(k.KEYS), {'status'})
        self.assertEqual(data['counts'].get('status', 0), 0)
