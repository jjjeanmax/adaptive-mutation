import unittest

import outside140 as e
import score140 as s

G = ('GET',0,200)
P = ('POST',1,202)


class OutsideArchive(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.model = e.p.models()

    def rows(self, seq, mode='clean'):
        doc = e.Template('k','v',0,999,seq)
        return list(e.replay(seq,'k',doc,'v',mode,self.model))

    def test_change_current_status(self):
        doc = e.Template('k','v',0,999,(G, G, P))
        first = self.rows(doc.steps)
        alt = list(e.replay((G,('GET',0,404),P),'k',doc,'v','clean',self.model))
        self.assertEqual(first[:2],alt[:2])

    def test_missing_status(self):
        seq = (G,)*12+(P,)*5
        a = self.rows(seq)
        b = self.rows(seq,'tenth')
        self.assertEqual(a[:10], b[:10])
        self.assertTrue(all(x[1:]==(x[1],)*5 for x in b[10:]))
        self.assertTrue(all(x[1:]==(x[1],)*5 for x in self.rows(seq,'empty')[1:]))

    def test_foreign(self):
        self.assertEqual(s.other_prefix((G,G,P),[(G,('GET',0,500),P)]),2)
        self.assertEqual(s.other_prefix((G,G,P),[(P,)]),0)

    def test_counter(self):
        a = s.metrics([1,4,5,63])
        self.assertEqual((a['q0'],a['active'],a['ambiguous'],a['wide']),(1,1,2,1))
        self.assertEqual((a['all_routine'],a['any_active']),(0,1))
        with self.assertRaises(ValueError):
            s.metrics([0])

    def test_all_sealed_rows(self):
        data = s.tape()
        self.assertEqual(len(data),690)
        for task in data.values():
            self.assertEqual(set(task),set(e.MODES))
            for mode in e.MODES:
                for base,run,exact,flex,force1,force2 in task[mode]:
                    self.assertIn(exact,(run,run|1))
                    self.assertIn(flex,(run,run|1))
                    self.assertIn(force1,(1,run))
                    self.assertIn(force2,(1,run))

    def test_paired_results(self):
        x = e.read('result140')
        self.assertEqual(x['trace'],s.PIN)
        self.assertEqual(sum(x['tie_changes'].values()),0)
        data = x['groups']
        for k,r in data.items():
            self.assertEqual(r['q0']+r['active']+r['ambiguous'],r['n'])
            self.assertEqual(sum(r[f'q{i}'] for i in range(1,6)),r['active'])
            if k.endswith(('/exact','/flex')):
                parent = data[k.rsplit('/',1)[0]+'/run139']
                self.assertEqual(r['q0'],parent['q0'])
                self.assertLessEqual(r['active'],parent['active'])
        for col in e.COLUMNS:
            n = sum(data[f'{g}/clean/{col}']['n'] for g in ('same','changed','missing'))
            self.assertEqual(n,3458)
            self.assertEqual(data[f'agent/clean/{col}']['n'],349)
