from collections import Counter
import json
import unittest

import compare240c as c


def stored(name):
    return json.loads((c.HERE/name).read_bytes())


class CompareTests(unittest.TestCase):
    def test_only_widen_source(self):
        self.assertEqual(c.compare(0, (2,1,1,1), (63,63,1,1)),
                         dict(changed=1,restored=1,lost=0,fixed_lost=1))
        self.assertEqual(c.compare(0, (1,1,1,1), (63,63,1,1))['lost'],1)
        for before,after in [((2,1,1,1),(63,63,1,2)),((2,1,1,1),(1,1,1,1)),
                             ((1,1,0,0),(63,63,0,0))]:
            with self.assertRaises(ValueError):
                c.compare(0,before,after)

    def test_where_the_new_rule_costs_a_correct_answer(self):
        prior = stored('compare240.json')['summary']
        revised = stored('compare240c.json')
        for mode in c.MODES:
            key = mode+'/both'
            before = prior[key]['total']
            after = revised['summary'][key]['total']
            changes = revised['differences'][key]
            self.assertEqual(before['excluded']-after['excluded'],82)
            self.assertEqual(before['correct']-after['correct'],19)
            self.assertEqual(changes[0]['restored'],82)
            self.assertEqual(changes[0]['lost'],19)
            self.assertFalse(any(changes[1:]))
            self.assertEqual(after['assigned'],6088)
            self.assertEqual(after['mismatch'],0)

    def test_consistent_aggregate_and_denominators(self):
        saved = stored('compare240c.json')
        for tag,group in saved['runs'].items():
            for run in group:
                run['phases'] = list(map(Counter,run['phases']))
            self.assertEqual(c.old.summarize(group),saved['summary'][tag])
            row = saved['summary'][tag]
            self.assertEqual(row['first']['observed'],90)
            self.assertEqual(row['first']['changes'],108)
            self.assertEqual(len(row['linked_runs']),4 if tag.endswith('/both') else 0)
        self.assertIsNone(saved['delivery'])
        self.assertIsNone(saved['corporate'])

    def test_identity_errors_are_distinct_from_phase_errors(self):
        s = stored('compare240c.json')['summary']
        for mode in c.MODES:
            def data(arm):
                return s[mode+'/'+arm]['total']
            self.assertEqual(data('common')['mismatch'],12)
            self.assertEqual(data('hidden')['linked'],0)
            self.assertEqual(data('disagree')['assigned'],4872)
            self.assertEqual(data('loss')['linked'],data('disagree')['linked'])
            self.assertGreater(data('loss')['correct'],data('loss')['linked'])

    def test_kit_seals(self):
        kit = stored('kitcheck240.json')
        self.assertEqual(kit['forecasts'],c.LOCK)
        self.assertTrue(kit['masks_and_bindings_equal'])
        self.assertEqual(kit['decisions'],60880)
        for mode in c.MODES:
            for arm in c.ARMS:
                seal = kit['tickets'][mode+'/'+arm]
                self.assertEqual(seal['requests'],6088)
                self.assertEqual(seal['profile'],kit['profile'])
                self.assertEqual(seal['gaps'],12 if arm=='common' else 0)
                self.assertEqual(seal['clock'],'replay')
        self.assertIsNone(kit['timely'])
        self.assertIsNone(kit['corporate'])
