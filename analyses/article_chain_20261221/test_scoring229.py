import itertools
import json
from pathlib import Path
import unittest

import bound229 as b
import score229 as a
import score229b as exit_audit
import fit229


class PhaseChecks(unittest.TestCase):
    def test_pins_and_mask_inclusion(self):
        doc = a.verify(a.load())
        self.assertEqual(len(doc['records']),288)
        for mask in range(1,64):
            a.compare([mask,1],[mask|1,1])
        for x,y in [([1,1],[2,1]),([1,1],[1,2]),([1,1],[65,1])]:
            with self.assertRaises(ValueError):
                a.compare(x,y)

    def test_table(self):
        spec = json.loads(a.live.RISK.read_bytes())
        self.assertEqual([spec['train'],spec['validation']],[122170,122140])
        self.assertEqual(spec['cuts'],[1,6,8,7,6,5])
        self.assertEqual(spec['model'],a.a.c.digest(a.live.f.MODEL))
        for modes in spec['calibration'].values():
            self.assertEqual(set(modes),set(fit229.f.MODES))
            for total,lost in modes.values():
                self.assertLessEqual(10*lost,total)
        # 50 copies across five modes represent ten observations.
        rows = [('clean',1,6,[(2,3,1)])]*50
        self.assertEqual(fit229.train(rows)[1][2,3,1],(100,6))
        self.assertFalse(fit229.train(rows[:-5])[1])

    def test_primary(self):
        s = json.loads((a.HERE/'score229.json').read_bytes())
        self.assertEqual(s['records'],a.LOCK)
        self.assertEqual(s['script'],a.a.c.digest(Path(a.__file__)))
        self.assertEqual(len(s['stats']),32)
        self.assertIsNone(s['corporate'])
        for key,row in s['stats'].items():
            self.assertEqual(row['full_pass'],0)
            for q in a.Q:
                self.assertEqual([sum(run[q][i] for run in s['runs'][key]) for i in range(3)],
                                 [row[f'q{q}'][v] for v in ('n','common','excluded')])
            self.assertEqual(row['pairs']['n'],524)
            if key.endswith('boundary/common'):
                n = 87 if key.startswith('clean/') else 88
                self.assertEqual(row['all']['excluded'],n)
                self.assertLess(len(row['passed']),6)

    def test_bound(self):
        values = [(0,2),(4,5),(3,4),(1,1),(3,11)]
        for n in range(10):
            ways = (list(itertools.compress(values,x)) for x in
                    itertools.product([0,1],repeat=len(values)))
            self.assertEqual(b.pack(values,n),max(sum(y for _,y in subset) for subset in ways
                             if sum(x for x,_ in subset)<=n))
        doc = json.loads((a.HERE/'bound229.json').read_bytes())
        self.assertEqual(doc['script'],a.a.c.digest(Path(b.__file__)))
        self.assertEqual(doc['modes']['clean']['full']['impossible'],[3,4,5])
        self.assertEqual(doc['modes']['both_bursts']['full']['impossible'],[5])

    def test_exit_witness(self):
        doc = exit_audit.audit(exit_audit.load())
        self.assertEqual(doc,json.loads((a.HERE/'score229b.json').read_bytes()))
        self.assertEqual(doc['groups']['early']['timely'],32)
        self.assertEqual(doc['groups']['continuing']['withdrawn'],0)
        self.assertEqual(doc['groups']['second']['timely'],64)
        self.assertIsNone(doc['phase_accuracy'])

    def test_reject_wrong_exit(self):
        for key in ('receipt','code','result','lane'):
            rows = exit_audit.load()
            row = rows[0]
            lane = row['first']
            stage = row['stages'][0]
            if key=='receipt':
                stage['received'][0][0] ^= 1
            if key=='code':
                row['workers'][lane][6] ^= 1
            if key=='result':
                row['workers'][lane][2] += 1
            if key=='lane':
                stage['lane'] ^= 1
            with self.assertRaises(ValueError):
                exit_audit.audit(rows)
