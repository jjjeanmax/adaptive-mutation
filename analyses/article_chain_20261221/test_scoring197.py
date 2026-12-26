"""Verify the frozen public summaries without reading the private request traces."""
from collections import Counter
import unittest

import score197 as s
import predict197 as p
from prepare135 import read, digest, HERE


class CounterTests(unittest.TestCase):
    def test_strict_next_group_and_queued_delay(self):
        times = [(10, ()), (15, ()), (20, ()), (26, ())]
        v = s.timing(times, [(5,0),(2,5),(2,2),(99,99)])
        self.assertEqual((v['n'],v['gaps'],v['updated_late'],v['with_queue_late']), (4,3,2,3))
        with self.assertRaises(ValueError):
            s.timing(times, [(1,-1)]*4)

    def test_observation_binding(self):
        h = p.Hint('r', 'prev', 'POST', 2)
        address = 256*(512*2+2*8+1)
        row = [9, 3, 1+address, 256*address + 32896]
        self.assertEqual(p.decode(row,9,3,h),8)
        for i in range(4):
            bad = row.copy()
            bad[i] += 1
            with self.assertRaises(ValueError):
                p.decode(bad,9,3,h)
        for other in (h._replace(service=1),h._replace(method='GET')):
            with self.assertRaises(ValueError):
                p.decode(row,9,3,other)

    def test_no_current_neighbor(self):
        class Item:
            def __init__(self,x):
                self.service = 1
                self.query = p.Report((),1,None,x,2)
        groups = [(0,[(0,Item(7),None),(1,Item(8),None)]),(3,[(2,Item(8),None)])]
        self.assertEqual(p.alternatives(groups,(True,)*3),{0:1_000_000,1:1_000_001,2:7})

    def test_rule_preserves_ambiguity_and_exclusions(self):
        row = [s.count(x, 8) for x in (8,1,3,63)]
        totals = sum((Counter(r) for r in row),Counter())
        self.assertEqual([totals[k] for k in ('n','correct','wrong','uncertain',
                                              'excluded','false_quiet')],[4,1,1,2,2,1])
        v = {'n':20,'correct':16,'excluded':1}
        cells = {f'q{i}':dict(v) for i in range(6)}
        self.assertTrue(all(s.phase_gate(cells)))
        cells['q4']['excluded'] += 1
        cells['q2']['correct'] -= 1
        self.assertEqual(s.phase_gate(cells),[True,True,False,True,False,True])


class Published(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.aggregates = read('score197')
        cls.records = read('sealed197')['records']

    def test_unchanged_gate_and_counts(self):
        report = self.aggregates
        self.assertEqual(len(report['scores']),42)
        self.assertIsNone(report['real_incidents'])
        self.assertIsNone(report['end_to_end'])
        for key,row in report['scores'].items():
            self.assertEqual(sum((Counter(row[f'q{i}']) for i in range(6)), Counter()),
                             row['all'])
            self.assertEqual(sum(map(Counter,report['runs'][key].values()), Counter()),
                             row['all'])
            self.assertEqual(row['pairs']['n'],328)
            self.assertEqual(row['all']['n'],6088)
            self.assertEqual(s.phase_gate(row),report['by_phase_before_timing'][key])
            self.assertEqual(row['all']['n'],sum(row['all'][k] for k in
                             ('correct','wrong','uncertain')))
            self.assertEqual(row['boundary']['n'],138)
            delta = report['changes_from_intact_194b'][key]
            self.assertEqual(row['all']['correct'],5691-delta['lost']+delta['gained'])
            self.assertEqual(row['all']['excluded'],17-delta['restored']+delta['newly_excluded'])

    def test_frozen_sources(self):
        for file,key in [('sealed197','predictions'),('times197','local_timing')]:
            self.assertEqual(digest(HERE/(file+'.json')),self.aggregates[key])
        self.assertEqual(len(self.records),504)
        self.assertEqual(len(read('times197')['timings']),216)
        self.assertEqual(read('sealed197')['pins'],p.pins())

    def test_error_accounting_and_consistency(self):
        for key,counts in self.aggregates['history'].items():
            mode, fault, rule = key.split('/')
            runs = [self.records[f'{mode}/{i}/{fault}/{rule}'] for i in range(12)]
            totals = Counter()
            for r in runs:
                totals.update(r['log'])
            self.assertEqual(dict(totals),counts)
            self.assertEqual(totals['hidden'],598 if mode=='single' else 540)
            self.assertEqual(totals['missed']+totals['caught'],totals['substituted'])
            self.assertEqual(totals['accurate']+totals['incorrect']+totals['refused'],
                             totals['hidden'])
            if fault=='joint':
                self.assertEqual(totals['missed'],totals['hidden'])
            if fault=='intact':
                self.assertEqual(totals['accurate'],totals['hidden'])
                for i,r in enumerate(runs):
                    self.assertEqual(r['masks'], self.records[f'{mode}/{i}/intact/trust']['masks'])
            if rule!='receiver':
                self.assertEqual(totals['repeat'],0)


if __name__ == '__main__':
    unittest.main()
