"""Boundary checks for two independent disclosure times and the phase ceiling."""
from collections import Counter
import json
import unittest

import intake156 as x


class Windows(unittest.TestCase):
    def setUp(self):
        self.left = x.Document('session','a',1,'one',1,10,30,'x','items')
        self.right = x.Document('session','b',1,'two',2,14,24,'x','access')

    def test_strict_availability(self):
        for t in (0,1,10,30,31):
            self.assertEqual(x.project(self.left,t,self.right),('unknown',None))
        self.assertEqual(x.project(self.left,11),('items',None))
        self.assertEqual(x.project(self.left,29),('items',None))

    def test_neighbour_is_not_visible_until_received(self):
        for t in (11,14,24,29):
            self.assertEqual(x.project(self.left,t,self.right),('items',None))
            self.assertEqual(x.project(self.left,t,self.right._replace(target='y')),
                             ('items',None))
        self.assertEqual(x.project(self.left,15,self.right),('items',True))
        self.assertEqual(x.project(self.left,15,self.right._replace(target='y')),('items',False))

    def test_wrong_version_or_join(self):
        for fields in (dict(version=2),dict(session='else'),dict(task='a'),dict(ticket='one')):
            self.assertEqual(x.project(self.left,15,self.right._replace(**fields)),('items',None))
        self.assertEqual(x.project(self.left,15,None),('items',None))

    def test_source_time_alone_is_not_delivery(self):
        self.assertFalse(x.visible(self.right._replace(available=2),3))
        self.assertFalse(x.visible(self.right._replace(available=1),3))
        self.assertFalse(x.visible(None,3))

    def test_expiry_between_acceptance_and_application(self):
        self.assertEqual(x.consume(['q3'],22,1,21),('q3',))
        self.assertEqual(x.consume(['q3'],22,1,22),x.ALL)
        self.assertEqual(x.consume(['q3'],None,1,21),x.ALL)
        self.assertEqual(x.consume(['q0','q3'],None,1,21),('q0','q3'))
        self.assertEqual(x.consume(['q0','q3'],None,1,x.AGE+1),x.ALL)
        with self.assertRaises(ValueError):
            x.consume(['q3','q3'],50,1,20)

    def test_admissibility_at_equality(self):
        cells = {('items',True):Counter(q0=1,q1=10),
                 ('items',False):Counter(q0=19)}
        self.assertEqual(x.bounds(cells)['ceiling'],{'q0':19,'q1':10})
        cells['items',False]['q0']-=1
        self.assertEqual(x.bounds(cells)['ceiling'],{'q0':18,'q1':0})

    def test_ambiguity_can_still_exclude(self):
        c = Counter()
        x.outcome(c,'t',['q0','q1'],'q2',True)
        x.outcome(c,'t',['q0'],'q0',False)
        self.assertEqual([c['t_'+k] for k in ('ambiguous','excluded','right','timely_right')],
                         [1,1,1,0])


class Archive(unittest.TestCase):
    def test_reconstruct_both_nodes(self):
        saved = json.loads((x.BASE/'intake156.json').read_bytes())
        self.assertEqual(saved['archive_index_sha256'],x.PINS)
        for node in x.PINS:
            versions = x.audit(x.TRIAL/node)
            self.assertEqual(versions,saved['nodes'][node])
            self.assertEqual(set(versions),{'v1','v2'})
            for result in versions.values():
                for kind,table in result['early'].items():
                    self.assertEqual(sum(table['ceiling'].values()),0)
                    self.assertEqual(len(table['cells']),5 if kind=='individual' else 10)
                    self.assertEqual(table['best_without_budget'],2400)
                c = result['all']
                self.assertEqual(c['both_at_dispatch'],2880)
                self.assertEqual(c['both_at_start'],2880)
                self.assertEqual(c['destination_before_start'],0)
                self.assertEqual(c['content_returns'],1152)
                self.assertEqual(c['applied_before_return'],0)
                self.assertEqual(c['no_use_timestamp'],1728)
                for event in ('issued','accepted','applied'):
                    self.assertEqual(c[event+'_before_use'],0)
                self.assertEqual(c['content_right_before_use'],0)
                self.assertGreater(result['delays_ns']['applied_after_use']['min'],0)
                for q in ('q3','q5'):
                    self.assertEqual(result['by_phase'][q]['content_returns'],480)
                self.assertEqual(c['recorded_right'],c['applied_right'])
                self.assertEqual(c['changed_by_application'],0)


if __name__=='__main__':
    unittest.main()
