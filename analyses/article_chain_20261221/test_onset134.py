"""Audit aggregate evidence counts without the original archive."""
from collections import Counter
import unittest

from onset134 import COLUMNS, MODES, PROFILES, classify, digest, read, report


class Onset(unittest.TestCase):
    def test_strict_boundaries_and_empty_history(self):
        for seen in ({},{'auth':9},{'auth':15}):
            x=classify(10,15,seen,seen,False)
            self.assertEqual((x['no_record'],x['no_delivery'],x['only_routine']),(1,1,0))
        x=classify(10,15,{'auth':10},{},True)
        self.assertEqual((x['no_record'],x['no_delivery'],x['previous_phase']),(0,1,1))
        with self.assertRaises(ValueError):
            classify(10,15,{},dict(flow=12),False)
        with self.assertRaises(ValueError):
            classify(10,10,{},{},False)

    def test_distinct_ownership(self):
        created=dict(direct_ambiguous=10,client_agent=12,client_legit=11)
        x=classify(10,15,created,dict(direct_ambiguous=10),False)
        self.assertEqual((x['recorded_direct'],x['delivered_direct'],x['delivered_possible']),(1,0,1))
        x=classify(10,15,created,dict(client_legit=11),False)
        self.assertEqual((x['only_routine'],x['delivered_possible']),(1,0))
        x=classify(10,15,created,created,False)
        self.assertEqual((x['only_routine'],x['delivered_direct'],x['delivered_possible']),(0,1,1))

    def test_sealed_profiles(self):
        doc=read('onset134_result')
        self.assertEqual(set(doc['modes']),set(MODES))
        for mode,item in doc['modes'].items():
            stem='r06_'+mode+'132'
            self.assertEqual(item['tape'],digest(stem+'_trace'))
            self.assertEqual(doc['source'],read(stem+'_trace')['meta']['source'])
            base=read(stem+'_result')['lead10']['measured']['results']['strict']['profiles']
            self.assertEqual(set(item['profiles']),set(PROFILES))
            for p,block in item['profiles'].items():
                cells=block['cells']
                self.assertEqual(len(cells),4)
                self.assertEqual(len(block['totals']),6)
                for i,lane in enumerate(cells):
                    self.assertEqual(len(lane),6)
                    self.assertEqual(sum(r['n'] for r in lane),72*119)
                    for q,r in enumerate(lane):
                        previous=base[p]['request']['cells'][i][q]
                        self.assertEqual(r['n'],sum(previous.values()))
                        self.assertEqual(r['wrong'],previous.get('wrong',0))
                        self.assertEqual(r['max_wrong'],r['n']//20)
                        self.assertTrue(all(0<=r[k]<=r['wrong'] for k in COLUMNS if k!='n'))
                        self.assertLessEqual(r['no_record'],r['no_delivery'])
                        self.assertLessEqual(r['no_delivery']+r['only_routine']+r['delivered_possible'],
                                             r['wrong'])
                        for key in ('delivered','recorded'):
                            self.assertLessEqual(r[key+'_direct'],r[key+'_possible'])
                        self.assertEqual(r['wrong']-r['recorded_possible'],r['residual_possible'])
                        self.assertEqual(r['wrong']-r['delivered_possible'],r['residual_delivered'])
                        self.assertLessEqual(r['no_record'],r['residual_possible'])
                        self.assertLessEqual(r['residual_possible'],r['residual_delivered'])
                for q,total in enumerate(block['totals']):
                    self.assertEqual(report(sum((Counter(lane[q]) for lane in cells),Counter())),total)

    def test_slower_q2(self):
        for mode,w,nothing,unseen,optimistic in [
                ('single',[101,94,98,109],216,235,[89,74,88,100]),
                ('bursts',[97,87,91,105],200,217,[84,71,79,96])]:
            block=read('onset134_result')['modes'][mode]['profiles']['slower_agent']
            cells=[r[2] for r in block['cells']]
            self.assertEqual([x['n'] for x in cells],[1650,1652,1649,1666])
            self.assertEqual([x['wrong'] for x in cells],w)
            self.assertEqual([x['residual_possible'] for x in cells],optimistic)
            self.assertEqual(block['totals'][2]['no_record'],nothing)
            self.assertEqual(block['totals'][2]['no_delivery'],unseen)
            self.assertEqual(sum(r['residual_possible']>r['max_wrong'] for r in cells),
                             3 if mode=='single' else 2)
