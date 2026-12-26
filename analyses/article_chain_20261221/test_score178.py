"""Check the frozen transfer study with public aggregates and sealed masks only."""
import unittest

import score178 as s


PARTS = {'r08b': (12, 6088), 'test': (36, 24355), 'r06': (216, 168686)}
PHASES = tuple(f'q{i}' for i in range(6))
MODES = ('clean', 'single', 'bursts')
MASKS = ('base', 'both', 'repeat', 'range', 'active', 'refined')


class ScoreRanges(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = s.forecasts()
        cls.results = s.c.read('score178')

    def test_seal_and_new_masks(self):
        d = self.results
        self.assertEqual(d['seal'], '1bec43913888d057eaa5482e1e8d839e57ac199fd9a5bb1356fc02831d28272c')
        self.assertEqual(d['seal'], s.PIN)
        self.assertEqual(tuple(self.raw['names']), MASKS)
        self.assertEqual(d['unbound'], {'r08b': 0, 'test': 314, 'r06': 1950})
        self.assertIsNone(d['receipt_times'])
        self.assertIsNone(d['corporate_validation'])
        for part, (n, _) in PARTS.items():
            runs = [self.raw['entries'][f'{part}/{i}'] for i in range(n)]
            self.assertEqual(sum(missing for missing, _ in runs), d['unbound'][part])
            for i, (_, rows) in enumerate(runs):
                for mode in MODES:
                    lost, *trace = rows[mode]
                    cols = s.c.recover(trace, len(MASKS))
                    prior = cols[2]
                    self.assertEqual(lost, sum(s.c.r.losses(len(prior), mode, i)))
                    for name, mask in zip(MASKS[2:], cols[2:], strict=True):
                        key = f'{part}/{mode}/{name}'
                        cell = d['runs'][key][str(i)]
                        self.assertEqual(len(mask), cell['total'])
                        self.assertEqual(mask.count(1), cell['quiet'])
                        diffs = [(x,y) for x,y in zip(prior, mask, strict=True) if x != y]
                        self.assertEqual(sum(not x & y for x,y in diffs), cell.get('disjoint',0))
                        self.assertEqual(sum(x.bit_count() == y.bit_count() == 1 for x,y in diffs),
                                         cell.get('conflict',0))
                        if name in ('active', 'refined'):
                            self.assertTrue(all(y & x == y and y.bit_count() == 1 for x,y in diffs))
                            self.assertEqual(len(diffs), cell['gain']+cell['introduced'])
                            if name == 'active':
                                self.assertTrue(all(y != 1 for _,y in diffs))

    def test_deltas_and_run_counts(self):
        d = self.results
        for key, cells in d['scores'].items():
            part, mode, name = key.split('/')
            runs, total = PARTS[part]
            per = d['runs'][key]
            change = d['changes'][key]
            self.assertEqual((len(per), change['n'], cells['all']['total']), (runs, runs, total))
            for f, n in cells['all'].items():
                self.assertEqual(n, sum(row[f] for row in per.values()))
            for f in ('gain','loss','introduced','new_false_quiet'):
                self.assertEqual(change[f], sum(row[f] > 0 for row in per.values()))
            for f, k in (('conflict','conflicts'), ('disjoint','disjoint')):
                self.assertEqual(change[k], sum(row.get(f,0) for row in per.values()))
        for table in ('scores', 'edges'):
            for key, cells in d[table].items():
                baseline = d[table][key.rsplit('/',1)[0]+'/repeat']
                if table == 'edges':
                    self.assertEqual(cells['all']['total'], 138)
                for f, n in cells['all'].items():
                    self.assertEqual(n, sum(cells[q][f] for q in PHASES))
                for q, row in cells.items():
                    ref = baseline[q]
                    self.assertEqual(row['total'], ref['total'])
                    self.assertEqual(row['total'], row['right']+row['unknown']+row['excluded'])
                    self.assertEqual(row['right']-ref['right'], row['gain']-row['loss'])
                    self.assertEqual(row['excluded']-ref['excluded'], row['introduced']-row['rescued'])
                    if key.endswith(('/active','/refined')):
                        self.assertEqual(row['loss']+row['rescued'], 0)
                        self.assertEqual(row['false_quiet']-ref['false_quiet'], row['new_false_quiet'])

    def test_previous_scores_and_pair_partition(self):
        d = self.results
        local, cross = s.c.read('score176b'), s.c.read('crossscore177')
        for part in PARTS:
            for mode in MODES:
                tag = f'{mode}/repeat'
                key = f'{part}/{tag}'
                if part == 'r08b':
                    if mode == 'clean':
                        continue
                    self.assertEqual(d['pairs'][key], local['pairs'][tag])
                    old = local['scores'][tag]
                else:
                    old = cross['scores'][key]
                for q, row in d['scores'][key].items():
                    for field in ('total','right','excluded','unknown','quiet','false_quiet'):
                        self.assertEqual(row[field], old[q][field])
        self.assertEqual(len(d['pairs']), 12)
        for key, cells in d['pairs'].items():
            self.assertTrue(key.startswith('r08b/'))
            self.assertEqual(cells['all']['n'], 328)
            self.assertEqual([cells.get(q,{}).get('n',0) for q in PHASES[1:]], [300,24,3,0,1])
            self.assertEqual(cells['q2']['right'], 0)
            for field in ('n','right','excluded'):
                self.assertEqual(cells['all'][field], sum(cells[q][field] for q in cells if q != 'all'))
            for row in cells.values():
                self.assertLessEqual(row['right']+row['excluded'], row['n'])

    def test_control_coverage_and_no_new_false_alarm(self):
        for part, tasks, n in (('agent',18,349), ('agent_tie',18,349), ('azure',654,3458)):
            for mode in MODES:
                traces = [s.c.recover(t[mode][1:], len(MASKS)) for t in self.raw['external'][part]]
                self.assertEqual(len(traces), tasks)
                for i, variant in enumerate(MASKS):
                    row = self.results['controls'][mode][part][variant]
                    values = [x for trace in traces for x in trace[i]]
                    self.assertEqual(len(values), n)
                    self.assertEqual((row['tasks'],row['total']), (tasks,n))
                    self.assertEqual(row['quiet'], values.count(1))
                    self.assertTrue(all(v & 1 for v in values))
                    for f in ('active','excluded','flagged','touched'):
                        self.assertEqual(row[f], 0)
                    if variant in s.VARIANTS:
                        self.assertEqual(row['introduced'], 0)
                    self.assertLess(5*row['quiet'], 4*n)
                    self.assertFalse(row['passed'])

    def test_no_candidate_eligible_for_timing(self):
        d = self.results
        for variant, expected in {
            'active': ((52,0,0), (34,0,0), (111,0,0), (104,1,0), (792,0,0), (588,1,0)),
            'refined': ((246,0,0), (255,0,0), (832,2,2), (898,2,1), (6513,4,4), (6794,3,2)),
        }.items():
            check = d['checks'][variant]
            self.assertTrue(check['controls'])
            self.assertIs(check['eligible_for_timing'], False)
            cases = [f'{part}/{mode}/{variant}' for part in PARTS for mode in ('single','bursts')]
            self.assertEqual(set(cases), set(check['by_condition']))
            for key, counts in zip(cases, expected, strict=True):
                cells = d['scores'][key]
                total = cells['all']
                self.assertEqual((total['gain'], total['introduced'], total['new_false_quiet']), counts)
                rule = check['by_condition'][key]
                self.assertEqual(rule, s.assess(cells))
                self.assertEqual(rule['counts'], [True]*6)
                self.assertTrue(rule['improved'])
                self.assertEqual(rule['safe'], counts[1:] == (0,0))


if __name__ == '__main__':
    unittest.main()
