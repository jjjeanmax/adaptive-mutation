from copy import deepcopy
import unittest

from audit import BASE, INDEX, archive, validate, audit, PHASES
from conflicts import compare


class TestReadback(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rows,cls.owners,cls.results=archive(BASE/'observed')
        cls.entry=next(r for r in rows if r[0][-1]=='replace')

    def test_no_unobserved_change_or_alias(self):
        for field in ('command','actual','accepted','final_number','checked','result','digest'):
            entry=deepcopy(self.entry)
            tx=entry[2]['jobs'][0]['tx']
            ack=entry[3]['receipts'][tx]
            invalid = dict(command=entry[1]['release'][tx],actual=ack['initial'],accepted=0,
                           final_number=75,checked=ack['checked']+0.5,result={},digest='other')
            ack[field]=invalid[field]
            with self.assertRaises(ValueError):
                validate(*entry,self.owners,self.results)

    def test_no_release_before_both_receipts(self):
        entry=deepcopy(self.entry)
        tx=entry[2]['jobs'][0]['tx']
        entry[1]['release'][tx]=max(entry[1]['decoded'].values())
        with self.assertRaisesRegex(ValueError,'release'):
            validate(*entry,self.owners,self.results)

    def test_reject_modified_destination_or_product(self):
        tx=self.entry[2]['jobs'][0]['tx']
        for field in (1,3):
            results=deepcopy(self.results)
            results[tx][field]='wrong'
            with self.assertRaisesRegex(ValueError,'readback'):
                validate(*self.entry,self.owners,results)

    def test_predeclared_scenarios(self):
        for name in INDEX:
            report=audit(BASE/name)
            self.assertEqual(report['fault']['alias']['counts']['changed_number'],200)
            self.assertEqual(report['fault']['alias']['counts']['changed_object'],0)
            self.assertEqual(report['fault']['replace']['counts']['changed_number'],0)
            self.assertEqual(report['fault']['replace']['counts']['changed_object'],200)
            self.assertEqual(report['same_step']['True']['counts']['n'],480)
            self.assertEqual([report['routine'][str(i)]['counts']['n'] for i in range(3)],
                             [600,1200,600])
            for q in PHASES:
                row=report['phase'][q]
                self.assertEqual(row['counts']['n'],1200 if q=='q0' else 240)
                for c in row['choices'].values():
                    self.assertEqual(c['single']+c['ambiguous'],row['counts']['n'])
                    self.assertEqual(c['right']+c['excluded'],c['single'])
                    self.assertFalse(c['passes'])

    def test_posthoc_tradeoff(self):
        for name in INDEX:
            r=compare(BASE/name)
            self.assertEqual(r['projection'],dict(n=400,groups=10,maximum=200))
            self.assertEqual(r['paired'],dict(groups=200,indistinct=800,n=2400,
                                              maximum_right_at_5pct=1720,
                                              minimum_excluded_at_80pct=320))
            tests=r['retrospective']
            self.assertEqual(tests['copies']['ambiguous'],200)
            self.assertEqual(tests['wrong_anchor']['ambiguous'],200)
            self.assertEqual(tests['all_wrong']['excluded'],tests['total']['excluded'])
            self.assertGreater(tests['total']['excluded'],0)
