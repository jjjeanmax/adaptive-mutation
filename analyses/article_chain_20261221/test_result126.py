"""Check the published counters without r05, r06 or optional learning dependencies."""
from collections import Counter
import hashlib
import json
from pathlib import Path
import unittest

HERE = Path(__file__).resolve().parent


def read(stem):
    return json.loads((HERE/(stem+'.json')).read_bytes())


class Results(unittest.TestCase):
    def test_population_and_grid(self):
        for mode in ('single', 'bursts'):
            log = read(mode+'126_result')
            self.assertEqual(hashlib.sha256((HERE/(mode+'126_trace.json')).read_bytes()
                             .replace(b'\r\n', b'\n')).hexdigest(), log['trace'])
            for exp in (log, log['delay5']):
                for rule, item in exp['results'].items():
                    rows = item['grid']
                    self.assertEqual(item['totals']['n'], 103032)
                    self.assertEqual(sum(r['n'] for r in exp['transitions'][rule]), 2594)
                    total = Counter()
                    failures = set()
                    indices = set()
                    for profile, phase, offset, counts in rows['cells']:
                        indices.add((profile, phase, offset))
                        total.update(counts)
                        n = sum(counts.values())
                        if counts.get('correct', 0)*5 < 4*n or counts.get('wrong', 0)*20 > n:
                            failures.add((profile, phase))
                    self.assertEqual(len(indices), 72)
                    self.assertEqual(sum(total.values()), 102816)
                    self.assertEqual(total, Counter(rows['total']))
                    self.assertEqual(total, sum(map(Counter, rows['phase']), Counter()))
                    self.assertEqual(18-len(failures), rows['passed'])
                    if rule == 'tempo':
                        self.assertEqual({q for _, q in failures}, {0, 2, 4, 5})
                self.assertEqual(exp['gate']['passed'], all(exp['gate']['conditions'].values()))
                self.assertFalse(exp['gate']['passed'])

    def test_pairing(self):
        for mode in ('single', 'bursts'):
            results = read(mode+'126_result')
            for exp in (results, results['delay5']):
                for rule, table in exp['paired'].items():
                    self.assertEqual(sum(map(Counter, table.values()), Counter()),
                                     Counter(exp['results']['tempo']['grid']['total']))
                    self.assertEqual(Counter({k:sum(v.values()) for k, v in table.items()}),
                                     Counter(exp['results'][rule]['grid']['total']))

    def test_explanation(self):
        for mode, counts in read('explain126').items():
            results = read(mode+'126_result')
            self.assertEqual(counts['trace'], results['trace'])
            newly = results['paired']['fresh']['uncertain']
            t = counts['totals']
            self.assertEqual(t['correct'], newly['correct'])
            self.assertEqual(sum(t.values())-t['correct'], newly['wrong'])
            self.assertEqual(len(counts['newly_resolved_per_run']), 216)
            for i, outcome in enumerate(('correct', 'wrong')):
                self.assertEqual(sum(v[i] for v in counts['newly_resolved_per_run']), newly[outcome])
                for split in ('by_profile', 'stage', 'rounded_score_decile'):
                    self.assertEqual(sum(v for key, v in counts[split].items()
                                         if key.endswith('/'+outcome)), newly[outcome])
            self.assertEqual(sum(v for key, v in counts['truth_prediction'].items()
                                 if key[0] != key[-1]), newly['wrong'])

    def test_matched_readings(self):
        a, b = [read(mode+'126_result')['pairs'] for mode in ('single', 'bursts')]
        combined = read('joint126_result')
        for q, n in [('3', 26), ('5', 7)]:
            self.assertEqual(a[q]['cohort'], b[q]['cohort'])
            for rule, totals in combined[q].items():
                x, y = a[q]['data'][rule], b[q]['data'][rule]
                self.assertEqual((len(x), len(y)), (n, n))
                for field, number in totals.items():
                    self.assertEqual(number, sum(bool(i[field]) and bool(j[field])
                                                 for i, j in zip(x, y, strict=True)))
