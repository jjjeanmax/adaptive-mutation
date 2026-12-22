from copy import deepcopy
import unittest

from audit import BASE, INDEX, AGE, archive, counts, paired, verify
from alternatives import compare
from adapter import predict


class Checks(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.pairs,*cls.tables = archive(BASE/'observed')
        cls.intact = next(p for p in cls.pairs if p[0][1]=='intact' and p[0][0]==3)

    def test_totals(self):
        for name in INDEX:
            pairs,*tables = archive(BASE/name)
            seen = set()
            rows = [r for pair in pairs for r in verify(*pair,*tables,seen)]
            self.assertEqual(counts(rows),(5120,1920,1280,1920))
            self.assertEqual(counts(rows,'open'),(5120,0,0,5120))
            self.assertEqual(counts(rows,'dual','original'),(5120,2560,640,1920))
            self.assertEqual(paired(rows),(640,240))
            self.assertEqual(counts([r for r in rows if r['readback_distinct']]),(4480,1280,1280,1920))
            self.assertEqual(counts([r for r in rows if r['fault']=='equal'],'value'),(640,0,0,640))
            self.assertEqual(counts([r for r in rows if r['fault']=='equal'],'effect'),(640,640,0,0))
            self.assertTrue(all(r['same'] and r['elapsed']<AGE for r in rows))

    def test_posthoc_bound(self):
        for name in INDEX:
            result = compare(BASE/name)
            self.assertEqual(result['ceiling'],4480)
            self.assertEqual(result['ordinary'],1600)
            self.assertEqual(result['loss'],dict(extra=640,correct=640,excluded=0))
            self.assertEqual(result['flips'],dict(tested=1920,different=1920))

    def rejects(self,edit):
        data = deepcopy(self.intact)
        edit(*data[1:])
        with self.assertRaises(ValueError):
            verify(*data,*self.tables,set())

    def test_rebound_operand(self):
        self.rejects(lambda l,r,a:r['usage'][0][0].__setitem__(1,-1))

    def test_competing_grant(self):
        self.rejects(lambda l,r,a:l['info']['rows'][0]['recipient'].update(slot=99))

    def test_post_decision_switch(self):
        self.rejects(lambda l,r,a:r.update(released=a[0]['applied']))

    def test_invalid_probe(self):
        self.rejects(lambda l,r,a:l['info']['rows'][0]['probes'].__setitem__(2,0))

    def test_changed_task(self):
        self.rejects(lambda l,r,a:a[1].update(tx=a[0]['tx']))

    def test_late_just_at_limit(self):
        f = self.intact[1]['info']
        self.assertTrue(all(len(x['dual'])==6 for x in predict(f,f['begin']+AGE,AGE)))

    def test_no_credit_for_unmatched_binding(self):
        log = deepcopy(self.intact[1])
        f = log['info']
        f['rows'][0]['echo'][2] = f['tasks'][1]
        a,b = predict(f,log['tick'],AGE)
        self.assertEqual(len(a['dual']),6)
        self.assertEqual(b,log['answers'][1])

    def test_repeated_cut_and_exposure(self):
        log = deepcopy(self.intact[1])
        f = log['info']
        f['rows'][0]['recipient']['seen'] = f['cut']
        r = predict(f,log['tick'],AGE)[0]
        self.assertEqual(len(r['dual']),2)
        self.assertIn('q0',r['open'])
        self.assertEqual(r['open'],['q0','q3'])
