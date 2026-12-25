"""Portable cross-checks using only committed outputs and the previous two archives."""
from collections import Counter
import unittest

import test_age134
from test_live127 import read, digest, decode


class Support(unittest.TestCase):
    def cases(self):
        for previous, result, inputs in test_age134.Age().cases():
            name = result['archive'] + '_' + result['mode'] + '134b'
            t, r = read(name+'_trace'), read(name+'_result')
            self.assertEqual(digest(name+'_trace'), read('pins134b')[name+'_trace.json'])
            self.assertEqual(r['sha256'], digest(name+'_trace'))
            self.assertEqual(t['meta']['origin'], previous['meta'])
            self.assertEqual(t['meta']['prior'], result['sha256'])
            names = (['strict'] if result['archive'] == 'r05'
                     else ['renew','ten','fresh','strict'])
            self.assertEqual(t['meta']['inputs'], names)
            self.assertEqual(t['meta']['outputs'],
                             ['prior','continue_only','ordinary_only','combined','plus_q1'])
            self.assertEqual(r['columns'], names + t['meta']['outputs'])
            self.assertEqual(len(t['runs']), len(previous['runs']))
            yield t, r, inputs

    def test_prior_identity_and_alternatives(self):
        for t, r, inputs in self.cases():
            previous = read(r['archive']+'_'+r['mode']+'134_trace')
            pos = len(t['meta']['inputs']) - 1
            for record, prior, source in zip(t['runs'], previous['runs'], inputs, strict=True):
                for values, old, baseline in zip(decode(record[1]), decode(prior[1]),
                                                 decode(source[1]), strict=True):
                    q = baseline[pos]
                    same, work, ordinary, both, extra = values
                    self.assertEqual(same, old[2])
                    self.assertEqual(both, ordinary if q == 6 else work)
                    self.assertIn(ordinary, (same, 0) if q == 6 else (same,))
                    self.assertIn(work, (q, 6) if q in (3, 4) else (same,))
                    self.assertIn(extra, (q, both) if q == 1 else (both,))
                    if ordinary != same:
                        self.assertEqual((same, ordinary), (6, 0))

    def test_pair_balance(self):
        for t, r, _ in self.cases():
            for kind in ('measured','delay5'):
                row = r[kind]
                self.assertEqual(set(row['results']), set(r['columns']))
                pairs = Counter()
                for cell in row['changes_vs_prior'].values():
                    for label, n in cell.items():
                        src, dst = label.split('/')
                        self.assertNotEqual(src, dst)
                        self.assertIn('uncertain', (src, dst))
                        pairs[src] -= n
                        pairs[dst] += n
                def totals(k, at):
                    return Counter(row['results'][k]['totals'][at])
                delta = totals('combined','application')
                delta.subtract(totals('prior','application'))
                self.assertEqual(delta, pairs)
                for at in ('request', 'receipt','application'):
                    ordinary = totals('ordinary_only', at)
                    prior = totals('prior', at)
                    self.assertEqual(ordinary['wrong'], prior['wrong'])
                    self.assertGreater(ordinary['correct'], prior['correct'])
                self.assertFalse(row['passed'])

    def test_queue(self):
        test_age134.Age.test_queue(self)

    def test_classes_and_baseline(self):
        test_age134.Age.test_class_checks_and_changes(self)
