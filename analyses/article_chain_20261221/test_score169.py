import json
import unittest
from collections import Counter, defaultdict
from unittest.mock import patch

import score169 as s
import return169 as r


class TestArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.doc = s.forecasts()
        cls.results = s.read('score169')

    def test_pins(self):
        self.assertEqual(self.results['seal'],s.PIN)
        for k,v in self.results['pins'].items():
            self.assertEqual(s.digest(s.HERE/k),v)
        with patch.object(s,'PIN','missing'),self.assertRaises(ValueError):
            s.forecasts()

    def test_each_call_referenced_once_per_experiment(self):
        for m in s.MODES:
            n = Counter()
            for group in self.doc['entries'].values():
                row = group[m]
                old = s.recover(row['observed'][1:],5)[0]
                for name,_,values,normal in s.views(row,old):
                    self.assertEqual(len(values),len(normal))
                    n[name] += len(values)
                    if name.split('/')[0] in ('empty','foreign'):
                        self.assertEqual(values,old)
                    if name=='changed/robust':
                        self.assertEqual(values,normal)
            self.assertEqual(set(n.values()),{6088})
            self.assertEqual(len(n),21)

    def test_new_quiet_not_credited_when_already_excluded(self):
        cells = defaultdict(Counter)
        s.account(cells,1,3,3)
        self.assertEqual(cells['q3']['introduced'],0)
        self.assertEqual(cells['all']['new_false_quiet'],1)
        s.account(cells,1,3,1)
        self.assertEqual(cells['all']['new_false_quiet'],1)

    def test_pairs_require_both(self):
        x = defaultdict(Counter)
        s.paired(x,[(3,0,1)], [0,3], [1,9])
        s.paired(x,[(3,0,1)], [0,3], [1,8])
        s.paired(x,[(3,0,1)], [0,3], [1,1])
        self.assertEqual(x['q3'],dict(n=3,right=1,excluded=1))
        with self.assertRaises(ValueError):
            s.paired(x,[(3,0,1)], [0,4], [1,8])

    def test_runs_and_changes(self):
        d = self.results
        self.assertFalse(d['receipt_measured'] or d['corporate_validation'])
        for k,v in d['scores'].items():
            self.assertEqual(sum(v['q'+str(i)]['total'] for i in range(6)),6088)
            self.assertEqual(d['outside'][k]['all']['total'],5950)
            self.assertEqual(d['order'][k]['all']['total'],6088)
            self.assertEqual(d['transitions'][k]['all']['changes'],108)
            for metric in ('total','right','excluded','gain','loss'):
                self.assertEqual(sum(d['per_run'][str(i)+'/'+k][metric]
                                     for i in range(12)),v['all'][metric])

    def test_no_gain_on_target_phase(self):
        for m,n in zip(s.MODES,(31,98,41)):
            k = m+'/observed/robust'
            change = self.results['comparisons'][k]
            self.assertFalse(change['passed'])
            self.assertEqual(change['right'],n)
            self.assertEqual(self.results['scores'][k]['q0']['gain'],n)
            self.assertEqual(change['q3'],0)
            self.assertEqual(change['new_false_quiet'],0)
            self.assertGreater(self.results['comparisons'][m+'/extra/robust']['new_false_quiet'],0)


class TestReturn(unittest.TestCase):
    def test_age_is_strict(self):
        d = r.DUE
        self.assertEqual(r.interval(d-2,d-1),'inside')
        self.assertEqual(r.interval(d-1,d),'overlap')
        self.assertEqual(r.interval(d,d+1),'outside')
        with self.assertRaises(ValueError):
            r.interval(2,1)

    def test_distinct_origins(self):
        with self.assertRaises(ValueError):
            r.duration(dict(clock_id='x',perf_ns=20),dict(clock_id='y',perf_ns=21))

    def test_counts(self):
        doc = json.loads((s.HERE/'return169.json').read_bytes())
        self.assertEqual(doc['script'],s.digest(s.HERE/'return169.py'))
        self.assertEqual(doc['source'],r.TRIAL)
        self.assertFalse(doc['execution'])
        groups = doc['counts']
        for k,v in groups['all'].items():
            for partition in ('KPF',('running','completed')):
                self.assertEqual(sum(groups[g].get(k,0) for g in partition),v)
        for row in groups.values():
            for name in ('choice','receipt','tight'):
                self.assertEqual(sum(row.get(name+'/'+k,0) for k in ('inside','outside','overlap')),
                                 row['blocks'])
        for step in ('0','100000'):
            for k,v in doc['resolution_sensitivity'][step].items():
                self.assertEqual(v,groups['all'][k])
        self.assertEqual(groups['all']['tight/overlap'],21)
        self.assertEqual(groups['all']['late_coord'],26)
        self.assertEqual(groups['running']['additional/after_reply'],72)
