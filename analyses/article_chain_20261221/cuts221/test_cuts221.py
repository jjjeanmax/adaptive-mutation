"""Tests of attribution and archived aggregates without access to the private input."""
import json
from pathlib import Path
import sys
import unittest
from collections import Counter, defaultdict

sys.path.insert(0, str(Path(__file__).resolve().parent))
import cuts221 as audit


class Boundaries(unittest.TestCase):
    def test_first_retained_record_is_after_the_cut(self):
        cells = defaultdict(Counter)
        audit.grade(cells, [4, 4, 5, 5], {1, 3}, [16, 63, 1, 33], [16, 16, 32, 3])
        self.assertEqual(cells['q4/before/cuts']['n'], 1)
        self.assertEqual(cells['q4/after/cuts']['all_six'], 1)
        self.assertEqual(cells['q4/after/continuous']['gained'], 1)
        end = cells['q5/after/continuous']
        self.assertEqual((end['n'], end['repaired'], end['new_exclusions']), (2, 1, 1))
        self.assertEqual((end['excluded'], end['single_error']), (1, 0))

    def test_empty_and_end_only_cuts_have_no_effect(self):
        for cuts in (set(), {2}):
            cells = defaultdict(Counter)
            audit.grade(cells, [0, 5], cuts, [1, 32], [1, 32])
            self.assertEqual(cells['q5/before/cuts'], cells['q5/all/continuous'])
            self.assertNotIn('q5/after/cuts', cells)

    def test_divergence_before_cut_fails_even_for_other_labels(self):
        with self.assertRaises(ValueError):
            audit.grade(defaultdict(Counter), [0, 5], {1}, [1, 32], [63, 32])


class Archived(unittest.TestCase):
    def test_pins_and_historical_comparisons(self):
        result = json.loads((audit.HERE/'summary.json').read_bytes())
        self.assertEqual(result['pins'], dict(audit.REPORTS, sealed211=audit.frozen.PIN))
        for name, pin in result['pins'].items():
            self.assertEqual(pin, audit.c.digest(audit.c.HERE/(name+'.json')))
        reports = {name: audit.c.ARCH.p.read(name) for name in audit.REPORTS}
        self.assertEqual(set(result['modes']), {'single', 'bursts'})
        for mode, cells in result['modes'].items():
            self.assertEqual(result['historical'][mode], audit.references(mode, cells, reports))
            for phase, n in (('q4', 960), ('q5', 200)):
                self.assertEqual(cells[phase+'/before/cuts'], cells[phase+'/before/continuous'])
                for arm in ('cuts', 'continuous'):
                    total = cells[f'{phase}/all/{arm}']
                    self.assertEqual(total['n'], n)
                    for key, value in total.items():
                        self.assertEqual(value, sum(cells[f'{phase}/{part}/{arm}'][key]
                                                    for part in ('before', 'after')))
                    start = cells[phase+'/all/cuts']
                    self.assertEqual(total['correct'], start['correct'] + total['gained'] - total['lost'])
                    self.assertEqual(total['excluded'], start['excluded'] + total['new_exclusions'] - total['repaired'])


if __name__ == '__main__':
    unittest.main()
