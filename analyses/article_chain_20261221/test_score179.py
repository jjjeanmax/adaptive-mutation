"""Only sealed masks and released aggregate labels are needed for these checks."""
from collections import Counter, defaultdict
import unittest

import score179 as s


SHIFTS = tuple(f'{w}/{j}' for w in (1,5) for j in range(10*w))
MODES = ('clean', 'single', 'bursts')
PARTS = {'r08b': (12,6088), 'test': (36,24355), 'r06': (216,168686)}
ARMS = ('repeat', 'fill', 'last', 'both')


class Omission(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # verify() checks every position of the original two outputs, including
        # controls, against the independently sealed fixed and shifted packets.
        cls.raw = s.forecasts()
        cls.results = s.c.read('score179')
        cls.fixed = s.c.read('score178')
        cls.shifted = s.c.read('offsetscore178')

    def test_seals_and_denominators(self):
        d = self.results
        self.assertEqual(d['seal'], '3b1db7312ccfcfecdf7fbdb07a2bd4768ddd33c18380b3e414bce7fa0ca0c064')
        self.assertEqual(s.PIN, d['seal'])
        self.assertEqual(tuple(self.raw['names']), ARMS)
        self.assertEqual(self.raw['parents'], [self.fixed['seal'], self.shifted['seal']])
        self.assertEqual(d['unbound'], self.fixed['unbound'])
        self.assertIsNone(d['receipt_times'])
        self.assertIsNone(d['corporate_validation'])
        self.assertEqual(len(self.raw['entries']), 264)
        self.assertEqual(set(self.raw['offsets']), {f'{i}/{k}' for i in range(12) for k in SHIFTS})
        for key, rows in d['scores'].items():
            part, mode, arm = key.split('/')
            runs, total = PARTS[part] if part in PARTS else PARTS['r08b']
            changes = d['changes'][key]
            self.assertEqual(changes['n'], runs)
            self.assertEqual(rows['all']['total'], total)
            self.assertLessEqual(changes['both'], changes['improved'])
            self.assertLessEqual(changes['both']+changes['harmed'], runs)
            for field, value in rows['all'].items():
                self.assertEqual(value, sum(rows[f'q{i}'][field] for i in range(6)))
            self.assertEqual(rows['all']['loss']+rows['all']['rescued'], 0)
            if key in d['edges']:
                self.assertEqual(d['edges'][key]['all']['total'], 138)

    def test_fixed_and_shifted_repeat_and_fill(self):
        d = self.results
        for part in PARTS:
            for mode in MODES:
                k = f'{part}/{mode}'
                for src, name, dst in ((self.fixed,k+'/repeat',k+'/repeat'),
                                       (self.shifted['fixed'],k,k+'/fill')):
                    self.assertEqual(d['scores'][dst], src['scores'][name])
                    if part == 'r08b':
                        self.assertEqual(d['pairs'][dst], src['pairs'][name])
                self.assertEqual(d['changes'][k+'/fill'], self.shifted['fixed']['changes'][k])
                if part == 'r08b':
                    self.assertEqual(d['edges'][k+'/repeat'], self.fixed['edges'][k+'/repeat'])
        for shift in SHIFTS:
            for name in ('repeat','fill'):
                key = f'{shift}/{name}'
                for field in ('scores','pairs','changes'):
                    self.assertEqual(d[field][key], self.shifted[field][key])

    def test_identify_both_error_profiles_without_releasing_positions(self):
        # auditoffset178 established exactly one distinct case per transition.
        # Each case must have its exact set of additional errors across all
        # offsets. Require a UNIQUE matching profile, not just inclusion.
        audit = s.c.read('auditoffset178')
        self.assertEqual(audit['seal'], self.shifted['seal'])
        self.assertEqual((audit['distinct'],audit['runs'],audit['occurrences']), (2,2,51))
        profiles = defaultdict(dict)
        for key, trace in self.raw['offsets'].items():
            run, shift = key.split('/', 1)
            for pos, row in enumerate(zip(*s.c.recover(trace,4), strict=True)):
                profiles[run,pos][shift] = row
        self.assertEqual(len(profiles), 6088)
        signatures = {
            (0,1): {(2,2,2,2):54, (63,2,63,63):6},
            (1,4): {(16,16,16,16):10, (63,16,63,63):45, (63,63,63,63):5},
        }
        runs = set()
        for (q, wrong), expected in signatures.items():
            errors = {k for k in SHIFTS if self.shifted['scores'][k+'/fill'][f'q{q}']['introduced']}
            self.assertEqual(len(errors), audit['locations'][f'q{q}_to_q{wrong}'])
            matches = [(run, group) for (run,_), group in profiles.items()
                       if {k for k,row in group.items() if row[:2] == (63,1<<wrong)} == errors]
            self.assertEqual(len(matches), 1)
            run, group = matches[0]
            runs.add(run)
            self.assertEqual(set(group), set(SHIFTS))
            self.assertEqual(Counter(group.values()), expected)
            self.assertTrue(all(1<<q not in row for row in group.values()))
        self.assertEqual(len(runs), 2)

    def test_pairs_by_phase_and_control_coverage(self):
        d = self.results
        self.assertEqual(len(d['pairs']), (60+3)*4)
        for key, cells in d['pairs'].items():
            self.assertEqual(cells['all']['n'], 328)
            self.assertEqual([cells.get(f'q{i}', {}).get('n',0) for i in range(1,6)], [300,24,3,0,1])
            self.assertEqual(cells['q2']['right'], 0)
            for f, n in cells['all'].items():
                self.assertEqual(n, sum(row[f] for phase,row in cells.items() if phase != 'all'))
            old = d['pairs'][key.rsplit('/',1)[0]+'/repeat']['all']
            self.assertEqual(d['checks'][key]['pairs'], cells['all']['right']-old['right'])
        for mode, sources in d['controls'].items():
            for source, rows in sources.items():
                ref = self.fixed['controls'][mode][source]['repeat'].copy()
                self.assertEqual(ref.pop('introduced'), 0)
                for name in ARMS:
                    self.assertEqual(rows[name], ref)
                    self.assertFalse(rows[name]['passed'])

    def test_relative_gains_are_separate_from_absolute_thresholds(self):
        d = self.results
        expected = {'repeat': (0,66,0,0,False), 'fill': (66,19,62,2,False),
                    'last': (66,66,62,0,True), 'both': (65,66,36,0,False)}
        for name, result in expected.items():
            eligible = [k for k in d['checks'] if k.endswith('/'+name) and '/clean/' not in k]
            self.assertEqual(len(eligible), 66)
            self.assertEqual(sum(k in d['pairs'] for k in eligible), 62)
            summary = d['summary'][name]
            self.assertTrue(summary['controls_identical'])
            self.assertEqual((summary['gains'], summary['no_harm'], summary['pair_gains'],
                              summary['distinct_errors'], summary['relative']), result)
            counts = Counter()
            passed = Counter()
            for k in eligible:
                cells = d['scores'][k]
                row = cells['all']
                phases = [cells[f'q{i}'] for i in range(6)]
                old = d['scores'][k.rsplit('/',1)[0]+'/repeat']
                improves = row['right'] > old['all']['right'] and all(
                    x['right'] >= old[f'q{i}']['right'] for i,x in enumerate(phases))
                safe = row['introduced'] == row['new_false_quiet'] == 0
                logical = [x['total'] > 0 and x['right']*5 >= 4*x['total']
                           and x['excluded']*20 <= x['total'] for x in phases]
                check = d['checks'][k]
                self.assertEqual((check['improved'],check['safe'],check['counts']),
                                 (improves, safe, logical))
                counts.update(gains=improves, no_harm=safe, safe_gains=safe and improves,
                              pair_gains=check.get('pairs',0)>0)
                if k[0].isdigit():
                    passed[k[0]] += all(logical)
            for key, n in counts.items():
                self.assertEqual(summary[key], n)
            self.assertEqual((passed['1'],passed['5']), (8 if name == 'fill' else 5,11))


if __name__ == '__main__':
    unittest.main()
