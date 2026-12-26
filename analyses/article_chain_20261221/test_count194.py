"""Cross-check released aggregates and forecasts without private material."""
from collections import Counter
import base64
import unittest
import zlib

import resolution194
import score194 as first
import score194b as second
from prepare135 import read, digest, HERE, pack


class Evidence(unittest.TestCase):
    def test_bounds_and_witness(self):
        proof = resolution194.evidence()
        self.assertEqual(pack(proof), pack(read('resolution194')))
        test = proof['paired']
        self.assertEqual(test['min_split'], 606)
        self.assertLess(605 + 2*test['cap'], test['needed'])
        self.assertGreaterEqual(min(test['correct']), test['needed'])
        self.assertLessEqual(max(test['excluded']), test['cap'])
        self.assertEqual(proof['whole_cell_pairs'], 756)

    def test_forecast_differences(self):
        self.assertEqual(digest(HERE/'sealed194.json'), first.SEAL)
        self.assertEqual(digest(HERE/'sealed194b.json'), second.SEAL)
        a = read('sealed194')
        b = read('sealed194b')
        self.assertEqual(first.p.pins(), a['pins'])
        self.assertEqual(second.p.pins(), b['pins'])
        self.assertEqual(a['records'].keys(), b['records'].keys())
        observed = {m: Counter() for m in ('clean', 'single', 'bursts')}
        for k,r in a['records'].items():
            old = first.unpack(r)
            mode, i = k.split('/')
            full = first.unpack(a['records']['clean/'+i])['refresh']
            good, wrong, outcomes, lengths = (zlib.decompress(base64.b64decode(raw))
                    for raw in b['records'][k]['columns'])
            self.assertEqual(good, full)
            self.assertEqual(bytes(x|y for x,y in zip(good,wrong,strict=True)),old['refresh'])
            self.assertEqual(outcomes.count(2), sum(v > 0 for v in lengths))
            observed[mode].update(n=len(full), hidden=r['missing'],
                                  queried=outcomes.count(2), members=sum(lengths))
        for mode, counts in observed.items():
            self.assertEqual(counts['n'],6088)
            if mode != 'clean':
                totals = read('score194b')['requests'][mode]
                self.assertEqual([counts[x] for x in ('hidden','queried','members')],
                                 [totals[x] for x in ('missing','question','members')])

    def test_by_phase_and_pairs(self):
        for doc in (read('score194'),read('score194b')):
            for name,group in doc['scores'].items():
                all_rows = group['all']
                self.assertEqual(all_rows['n'],6088)
                for k,v in all_rows.items():
                    self.assertEqual(sum(group['q'+str(i)][k] for i in range(6)),v)
                self.assertEqual(doc['pairs'][name]['all']['n'],328)
                self.assertEqual(all_rows['correct']+all_rows['wrong']+all_rows['uncertain'],6088)

    def test_alarms_are_not_corrections(self):
        fault = read('fault194')
        self.assertFalse(fault['valid_for_phase_claims'])
        for mode, counter in read('audit194').items():
            totals = fault['results'][mode+'/all/answer']['all']
            self.assertEqual(counter['new_exclusions'],totals['newly_excluded'])
            self.assertEqual(counter['right'],totals['correct'])
            self.assertLess(counter['contradicted'],counter['incorrect_receipts'])
            self.assertLess(counter['new_after_alarm'],totals['newly_excluded'])
