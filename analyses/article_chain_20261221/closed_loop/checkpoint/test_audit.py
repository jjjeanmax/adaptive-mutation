from copy import deepcopy
import unittest

from audit import BASE, INDEX, archive, validate, audit, distribution
from limits import observed_bound, older


class TestValidation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.rows,cls.owners,cls.effects = archive(BASE/'observed')
        cls.entry = next(r for r in cls.rows if r[0][-2:]==['intact','checkpoint'])

    def test_digest_clocks_and_replay(self):
        for field in ('digest','ready','delivery','wrong_phase','bad_target','bad_cohort'):
            row = deepcopy(self.entry)
            tx = row[2]['jobs'][0]['tx']
            receipt = row[3]['receipts'][tx]
            if field=='digest':
                receipt['digest'] = 'bad'
            if field=='ready':
                receipt['accepted'] = receipt['done']
            if field=='delivery':
                row[1]['issued'][tx] = receipt['begin']
            if field=='wrong_phase':
                receipt['phases'] = ['unsupported']
            if field=='bad_target':
                row[1]['prefix']['work'][tx]['target'] = 'other'
            if field=='bad_cohort':
                row[1]['prefix']['entries'][0]['scope'][0] = 'foreign'
            with self.assertRaises(ValueError):
                validate(*row,self.owners,self.effects)

    def test_no_silent_relabelling(self):
        job = self.entry[2]['jobs'][0]
        owners = deepcopy(self.owners)
        owners[job['task']][1] = 'other'
        with self.assertRaisesRegex(ValueError,'reference'):
            validate(*self.entry,owners,self.effects)
        effects = deepcopy(self.effects)
        effects[job['tx']][1] = 'other'
        with self.assertRaisesRegex(ValueError,'database'):
            validate(*self.entry,self.owners,effects)

    def test_fractional_clock(self):
        row = deepcopy(self.entry)
        row[1]['issued'][row[2]['jobs'][0]['tx']] = row[1]['tick']+0.5
        with self.assertRaisesRegex(ValueError,'integer clocks'):
            validate(*row,self.owners,self.effects)

    def test_common_fault_and_late_differ(self):
        for n in INDEX:
            report = audit(BASE/n)
            rows = report['checkpoint']['condition']
            self.assertEqual(rows['intact']['choices']['use']['right'],80)
            self.assertEqual(rows['both']['choices']['use']['excluded'],80)
            self.assertEqual(rows['late']['choices']['use']['ambiguous'],80)
            for name in ('bad_order','bad_ownership','no_order','no_ownership','registry'):
                self.assertEqual(rows[name]['choices']['use']['ambiguous'],80)
            for phase,tally in report['checkpoint']['phase'].items():
                c = tally['choices']['use']
                self.assertEqual(c['right']+c['excluded']+c['ambiguous'],tally['counts']['n'])
                self.assertEqual(c['right'],40 if phase=='q0' else 20)

    def test_old_corruptions(self):
        for name in INDEX:
            rows = older(name)
            self.assertEqual(rows['intact'],dict(n=40,old=40,new=40))
            for k in ('sent','started','approved','returned','alias'):
                self.assertEqual(rows[k]['new'],0)
                self.assertEqual(rows[k]['old'],20 if k=='alias' else 40)

    def test_collisions(self):
        for name in INDEX:
            for v in observed_bound(name).values():
                self.assertEqual((v['n'],v['groups'],v['maximum']),(160,8,80))
                for h in v['histogram'].values():
                    self.assertEqual(sorted(h.values()),[10,10])

    def test_quantiles(self):
        self.assertEqual(distribution(range(20,0,-1)),
                         dict(n=20,median_ns=10.5,p95_ns=19,max_ns=20))
