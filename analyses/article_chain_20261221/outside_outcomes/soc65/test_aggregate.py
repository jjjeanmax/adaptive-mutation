"""Check the published GUIDE aggregates offline. Full replay needs the original CSVs."""
from fractions import Fraction
import json
from pathlib import Path
import unittest

from guide import SUMMARY, LEVELS, SPLITS, TP, BP, FP


class AggregateTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.data = json.loads(SUMMARY.read_bytes())
        cls.queues = json.loads((Path(__file__).resolve().parents[1] /
                                 'real65' / 'counts.json').read_bytes())

    def test_population_and_queue_join(self):
        v, source = self.data, self.queues['test']
        q = v['quality']
        self.assertEqual(v['source_sha256'], 'fdfd7523efd6e3c26bd0290ba6acbcb237196cf923dd56a28e96802035db35a3')
        self.assertEqual((q['input_rows'], q['cases'], q['organizations']),
                         (source['rows'], source['incidents'], source['organizations']))
        self.assertEqual(q['eligible'], q['cases'])
        self.assertEqual(q['first_rows'], q['distinct_first_alerts'] + q['extra_first_rows'])
        self.assertEqual(sum(q['rows_by_grade'].values()), q['input_rows'])
        self.assertEqual(sum(v[s]['included'] for s in SPLITS), q['cases'])
        self.assertEqual(q['organizations'], v['all']['orgs'])
        self.assertEqual(sum(v[s]['orgs'] for s in SPLITS) - q['organizations'], 2777)
        for level in LEVELS:
            for field, grade in zip(('tp', 'bp', 'fp'), (TP, BP, FP)):
                n = v['all'][level]['bounds'][field]
                self.assertEqual(n, source['grades'][grade])
                self.assertEqual(sum(v[s][level]['bounds'][field] for s in SPLITS), n)
        rows = self.queues['rank_1_to_20']
        self.assertEqual([sum(r[k] for r in rows) for k in ('ambiguous','conflicting','tp_bp','foreign_links')],
                         [5457, 3986, 1738, 9530])

    def test_group_bounds_and_nesting(self):
        for split in ('all', *SPLITS):
            data = self.data[split]
            cells, pairs, best = 0, data['included'], 0
            for level in LEVELS:
                with self.subTest(split=split, level=level):
                    b = data[level]['bounds']
                    self.assertEqual(b['tp'] + b['bp'] + b['fp'], data['included'])
                    self.assertEqual(b['cases'], data['included'])
                    self.assertEqual(b['max_binary'] + b['disjoint_opposite_pairs'], b['tp']+b['bp'])
                    self.assertLessEqual(cells, b['cells'])
                    self.assertGreaterEqual(pairs, b['disjoint_opposite_pairs'])
                    self.assertLessEqual(best, b['max_three'])
                    cells, pairs, best = b['cells'], b['disjoint_opposite_pairs'], b['max_three']
                    self.assertTrue(b['organizations_with_mixed'] <= b['mixed_tp_bp'] <= pairs)
                    self.assertLessEqual(pairs, min(b['in_mixed'][TP], b['in_mixed'][BP]))
                    for g, other in (('tp','bp'), ('bp','tp')):
                        quota = b[g+'_limit']
                        self.assertEqual(quota['n'], b[g])
                        self.assertEqual(quota['allowed_other_exclusions'], b[other] // 20)
                        self.assertEqual(quota['required'], (4*b[g]+4)//5)
                        self.assertEqual(quota['upper'], int(Fraction(*quota['relaxed'])))
                        self.assertLessEqual(quota['upper'], b[g])

    def test_org_exclusion_metrics(self):
        for split in ('all', *SPLITS):
            data = self.data[split]
            for level in LEVELS:
                comp = data[level]
                b = comp['bounds']
                self.assertEqual(comp['baseline'], data['category']['baseline'])
                self.assertEqual(sum(comp['organizations'][k] for k in ('better','tied','worse')),
                                 comp['profile']['organizations'])
                for name in ('baseline', 'profile'):
                    with self.subTest(split=split, level=level, rule=name):
                        m = comp[name]
                        hard, sel = m['hard'], m['selective']
                        self.assertEqual(m['n'], b['tp']+b['bp'])
                        self.assertEqual(sum(hard.values()), m['n'])
                        self.assertEqual(sum(sel.values()), m['n'])
                        self.assertEqual(hard.get('true_positive',0)+hard.get('false_negative',0), b['tp'])
                        self.assertEqual(sum(v for k,v in sel.items() if k.startswith('tp_as_')), b['tp'])
                        self.assertLessEqual(m['fallback_n'], m['n'])
                        self.assertEqual(len(m['bins']), 10)
                        self.assertEqual(sum(c['n'] for c in m['bins']), m['n'])
                        self.assertEqual(sum(c['tp'] for c in m['bins']), b['tp'])
                        error = sum(abs(c['tp']-c['sum_p']) for c in m['bins'])/m['n']
                        self.assertAlmostEqual(m['ece10'], error, delta=1e-12)
                        self.assertTrue(0 <= m['brier'] <= 1 and 0 <= m['macro_brier'] <= 1)

    def test_scope_of_findings(self):
        full = self.data['all']['evidence']
        b, profile = full['bounds'], full['profile']
        self.assertEqual((b['mixed_tp_bp'], b['organizations_with_mixed'],
                          b['disjoint_opposite_pairs']), (808, 412, 3671))
        self.assertEqual((profile['n'],profile['organizations'],profile['fallback_n']),
                         (210755,2602,89704))
        self.assertEqual((profile['selective']['tp_as_tp'], profile['selective']['bp_as_tp']),
                         (2878,3124))
        self.assertLess(profile['brier'], full['baseline']['brier'])
        private = self.data['Private']['evidence']
        self.assertGreater(private['profile']['brier'], private['baseline']['brier'])


if __name__ == '__main__':
    unittest.main()
