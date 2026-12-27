"""Cross-check published aggregate tables without querying the data service."""
from collections import Counter
import json
import unittest

import audit as a


class Tables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.raw = json.loads((a.HERE/'results.json').read_bytes())
        cls.before = json.loads((a.HERE/'forecasts.json').read_bytes())

    def test_hashes_and_selection(self):
        pages = self.raw['pages']
        self.assertEqual(self.raw['revision'],self.before['revision'])
        self.assertEqual(self.raw['revision'],a.REV)
        self.assertEqual(self.raw['plan'],a.sha(
            (a.HERE/'PLAN.md').read_bytes().replace(b'\r\n',b'\n')))
        self.assertEqual([[p['offset'],p['sha256_pages']] for p in pages],self.before['pages'])
        self.assertEqual(len(set(h for p in pages for h in p['sha256_pages'])),36)
        self.assertEqual([p['offset'] for p in pages],
                         [250_000_000+500_000_000*i for i in range(12)])
        self.assertEqual(sum(p['rows'] for p in pages),3600)

    def test_identical_forecast_and_calibration(self):
        for key in ('model','instance'):
            raw,prior = self.raw[key], self.before[key]
            for field in ('forecast_digest','calibration_bins','answers'):
                self.assertEqual(raw[field],prior[field])
            cal = Counter()
            for i in range(12):
                item = raw['windows'][str(i)]
                before = prior['windows'][str(i)]
                self.assertEqual(item['grouping'],before['grouping'])
                self.assertNotIn('truth',before)
                if i<4:
                    self.assertEqual(before,item)
                    cal.update(item['calibration'])
            self.assertEqual(cal,sum(map(Counter,prior['calibration_bins']),Counter()))

    def test_confusion_totals(self):
        for key in ('model','instance'):
            raw = self.raw[key]
            totals = {m:Counter() for m in a.METHODS}
            truth = Counter()
            for i in range(4,12):
                item = raw['windows'][str(i)]
                ref = Counter(item['truth'])
                truth.update(ref)
                self.assertEqual(sum(ref.values()),item['grouping']['pairs'])
                stats = item['methods']
                self.assertEqual(stats['keep']['correct'],ref['active'])
                self.assertEqual(stats['keep']['stale'],ref['done'])
                self.assertEqual(stats['conservative']['uncertain'],sum(ref.values()))
                for m,counts in stats.items():
                    totals[m].update(counts)
                    self.assertEqual(counts['n'],sum(ref.values()))
                    self.assertEqual(counts['unverified_singleton']+counts['uncertain_unverified'],
                                     sum(ref.values())-ref['active']-ref['done'])
                    self.assertEqual(counts['correct']+counts['errors_max']+counts['uncertain'],
                                     sum(ref.values()))
                    self.assertEqual(counts['errors_min'],counts['stale']+counts['premature'])
            self.assertEqual(truth,raw['truth'])
            for m,counts in totals.items():
                self.assertEqual(a.report(counts),raw['methods'][m])
