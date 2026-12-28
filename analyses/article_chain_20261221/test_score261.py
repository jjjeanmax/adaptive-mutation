"""Audit denominators and changes between the frozen 261 studies."""
import json
import unittest
from collections import Counter

import score261b as b
import score261c as c
import score261e as e
import cause261d as d
import routine261c as r
from capture261e import HERE, a, ARMS, MODES, DEST, unpack


class Audit(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.first = json.loads((HERE/'score261.json').read_bytes())
        cls.b = b.read()
        cls.c = c.read()
        cls.e = json.loads(e.DEST.read_bytes())
        cls.masks = json.loads(DEST.read_bytes())

    def test_denominators(self):
        for study in (self.first,self.b,self.c,self.e):
            self.assertIsNone(study['corporate'])
            self.assertIsNone(study['primary_delivery' if 'primary_delivery' in study else 'delivery'])
            for k,parts in study['calls'].items():
                row = parts['all']
                self.assertEqual(row['n'],6088)
                for col in ('correct','excluded','wrong','ambiguous','n'):
                    self.assertEqual(sum(parts[f'q{i}'][col] for i in range(6)),row[col],k)
                self.assertEqual(row['n'],row['correct']+row['wrong']+row['ambiguous'])
                self.assertEqual(parts['first']['n'],93)
                self.assertEqual(parts['pairs']['n'],524)
                self.assertEqual(parts['pair_q3']['n'],3)

    def test_same_control(self):
        for mode in ('both_single','both_bursts'):
            initial = self.first['calls'][mode+'/current']
            for row in (self.b['calls'][mode+'/0/current'], self.c['calls'][mode+'/0/current']):
                for tag in ('all','first','pairs','pair_q3'):
                    self.assertEqual(initial[tag]['correct'],row[tag]['correct'])
            self.assertEqual(self.b['calls'][mode+'/0/agree']['all']['correct'],
                             self.c['calls'][mode+'/0/original_base']['all']['correct'])

    def test_aggregate_gates(self):
        summary = c.summary(self.c)['views']
        for arm,expected in [('current',3),('original_base',5),('original_conditioned',14),
                             ('original_forced',10),('no_notice_conditioned',0)]:
            self.assertEqual(sum(summary[arm]),expected)
        self.assertEqual(self.e['passes_out_of_16'],
                         dict(conditioned=14,scoped=14,untrusted=0,any_read=0))

    def test_paired_results(self):
        for mode in MODES:
            base = self.c['calls'][mode+'/original_conditioned']
            for arm in ARMS:
                row = self.e['calls'][mode+'/'+arm]
                for tag in ('all','first','pairs','pair_q3'):
                    self.assertEqual(base[tag]['correct'],row[tag]['correct']+row[tag]['loss'])
                    if arm=='scoped':
                        self.assertEqual(row[tag]['loss'],0)
                self.assertLessEqual(row['all']['excluded'],base['all']['excluded'])

    def test_q3_loss(self):
        row = self.e['calls']['both_bursts/0/untrusted']
        self.assertEqual((row['first']['loss'],row['q3']['loss'],row['all']['loss']),(22,22,22))
        self.assertEqual(self.e['unique_transition_refinements'],dict(n=16,first=16,q3=16))

    def test_raw_controls(self):
        self.assertEqual(a.c.digest(DEST),e.LOCK)
        self.assertEqual(len(self.masks['records']),204)
        total = Counter()
        for key,entry in self.masks['records'].items():
            for old,scoped,untrusted,any_read in unpack(entry):
                self.assertEqual(old,scoped)
                self.assertIn(untrusted,(old,old|1))
                self.assertIn(any_read,(untrusted,untrusted|1))
                total[key.split('/',1)[1]] += 1
        self.assertEqual(total,dict.fromkeys(MODES,6088))

    def test_fixture(self):
        original = json.loads(r.DEST.read_bytes())
        self.assertEqual(r.run(),original)
        results = d.run()
        self.assertEqual(json.loads(json.dumps(results)),json.loads(d.DEST.read_bytes()))
        model = d.CompletionModel(json.loads(d.p.f.MODEL.read_bytes()))
        rules = d.fit.table()
        for k,group in results['masks'].items():
            waits,step,hide = map(int,k.split('/'))
            expected = r.run_task(model,rules,waits,step*1_000_000,bool(hide))
            self.assertEqual(group['collapsed'],expected)

    def test_control_mass(self):
        self.assertEqual(len(self.masks['routine']),200)
        values = e.routine(self.masks['routine'])
        self.assertEqual(values,self.e['routine'])
        for arm in ARMS:
            for band,total in [('continuous',4800),('after_gap',1200)]:
                row = values[f'{band}/any/total/{arm}']
                self.assertEqual(row['n'],total)
                self.assertEqual(row['correct']+row['ambiguous_kept']+row['excluded'],total)
        self.assertEqual(values['continuous/any/total/conditioned']['excluded'],1440)
        self.assertEqual(values['continuous/any/total/scoped']['ambiguous_kept'],1440)
        self.assertEqual(values['continuous/any/total/scoped']['excluded'],0)
