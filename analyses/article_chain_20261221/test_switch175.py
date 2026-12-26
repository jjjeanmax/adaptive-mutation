"""Synthetic tests and reconciliation of the published aggregate; no private data."""
import json
import unittest

import switch175 as x


class Histories(unittest.TestCase):
    def test_batch_is_not_a_source(self):
        a,b = ('A',3,4),('B',1,5)
        first = (1,'a',a,1,'b')
        other = (1,'b',b,2,'b')
        after = (2,'b',a,1,'b')
        out = x.features([first,other,after])
        self.assertEqual(out[:2],x.features([other,first])[-1::-1])
        self.assertEqual(x.signals_for(out[1])['fresh'],1)
        self.assertEqual(x.signals_for(out[2])['method_change'],1)
        self.assertEqual(out[0],x.features([(1,'x',a,1,'x')])[0])
        self.assertRaises(ValueError,x.features,[first,(2,'a',a,1,'a')])

    def test_both_orders_and_opaque_tokens(self):
        def batch(offset):
            return [(t,'x',(m,host+offset,obj+offset),1,'x')
                    for t,m,host,obj in [(1,'a',1,2),(1,'b',1,3),(2,'b',1,3)]]
        a = x.features(batch(0))
        self.assertEqual(a,x.features(batch(14)))
        self.assertEqual(len(a[2]['object']),2)
        self.assertEqual(x.signals_for(a[2])['method_change'],0)
        self.assertEqual(x.signals_for(a[2])['object_change'],0)

    def test_gap_cannot_reveal_fields(self):
        stream = [(t,'x',None if t==2 else ('a',1,2),1,'x') for t in (1,2,3,4)]
        views = x.features(stream)
        self.assertEqual(x.signals_for(views[2])['previous_visible'],0)
        self.assertEqual(x.signals_for(views[3])['regular'],0)
        self.assertEqual(x.signals_for(views[3])['irregular'],0)

    def test_same_prediction_is_required(self):
        def p(v):
            return x.features([(1,'x',('a',1,2),v,'x')])[0]
        self.assertNotEqual(p(1)['method'],p(2)['method'])
        c = x.collisions([(0,'at','old',p(1))],[(0,1,p(2)),(1,2,p(1))])
        self.assertEqual(c['at/all/gaps']['cross_run'],1)
        self.assertEqual(c['at/all/gaps']['correct_controls'],1)

    def test_missing_first_and_group_multiplicity(self):
        self.assertEqual(x.visible([0,1,2,3],[1,2,2,3],[True,False,False,False]),[1,2])
        self.assertEqual(x.visible([0],[1],[True]),[])
        self.assertEqual(x.outcome(1,0,1),'old')
        self.assertEqual(x.outcome(3,0,1),'ambiguous')
        self.assertEqual(x.outcome(5,0,1),'other_set')
        self.assertEqual(x.outcome(4,0,1),'other_single')


class Published(unittest.TestCase):
    def test_transition_counts_and_scope(self):
        data = json.loads((x.HERE/'switch175.json').read_bytes())
        expected = [(105,6,3,86,2,1,3),(93,30,3,69,2,1,8),(90,27,3,75,1,4,7)]
        for mode,values in zip(x.b.MODES,expected,strict=True):
            doc = data['results'][mode]
            self.assertEqual(doc['counts']['all']['changes'],108)
            self.assertEqual(doc['counts']['q0']['changes'],17)
            self.assertEqual(doc['counts']['q0']['visible_followup'],0)
            t = doc['tables']['at/all']
            v = doc['tables']['first_visible/all']
            n = doc['collisions']['at/all/gaps']['shared']
            self.assertEqual((t['n'],t['old'],t['other_single'],v['right'],v['old'],v['other_single'],n),values)
            self.assertEqual(v['n'],90)
            self.assertEqual(doc['tables']['first_visible/q1']['excluded'],v['excluded'])
            self.assertEqual(sum(doc['tables'][f'first_visible/q{q}']['right'] for q in range(2,6)),62)
            self.assertEqual(doc['split']['visible_excluded'],doc['split']['other_visible_exclusions']
                             +t['excluded']+doc['tables']['after/all']['excluded'])
            for row in doc['tables'].values():
                self.assertEqual(row.get('n',0),sum(row.get(k,0) for k in ('ambiguous','right','excluded')))


if __name__=='__main__':
    unittest.main()
