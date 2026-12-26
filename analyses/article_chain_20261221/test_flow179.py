"""Invented observations and public aggregate identities, without private rows."""
from collections import Counter
import unittest

import flow179 as f


def item(at,name,before,after,obj,service='s',method='GET',status=200):
    return at,(name,before,(service,obj),method),(after,status)


class Closed(unittest.TestCase):
    def test_strictly_previous_group(self):
        rows = [item(10,'p','k','k',1),item(10,'x','k','k',2),item(20,'y','k','k',3)]
        proof = {('p','k','k','s'):('flow',True)}
        expected = ['outside']*3
        self.assertEqual(f.project(rows,proof)[0],expected)
        self.assertEqual(f.project(rows,proof,reverse=True)[0],expected)
        self.assertEqual(f.project([rows[1],rows[0],rows[2]],proof)[0],expected)

    def test_change_only_after_close(self):
        rows = [item(100,'p','a','b',1),item(200,'x','b','b',2)]
        proof = {('p','a','b','s'):('flow',True)}
        self.assertEqual(f.project(rows,proof)[0],['outside','flow'])
        self.assertEqual(f.project(rows,proof,reset=True)[0],['outside','outside'])
        for wrong in [('q','a','b','s'),('p','a','b','other'),('p','a','a','s')]:
            self.assertEqual(f.project(rows,{wrong:('flow',True)})[0],['outside','other'])
        for evidence in [('flow',False),('auth',True),(None,None)]:
            self.assertEqual(f.project(rows,{('p','a','b','s'):evidence})[0],['outside','other'])

    def test_same_time_chain_end(self):
        initial = [item(1,'p','k','j',1),item(1,'x','j','q',2)]
        proof = {('x','j','q','s'):('flow',True)}
        for rows in (initial,initial[::-1]):
            answers,stats = f.project(rows+[item(2,'z','q','q',3)],proof)
            self.assertEqual(answers,['outside','outside','flow'])
            self.assertEqual(stats,dict(changes=2,same_tick_new_key=1))
        for bad in (item(1,'z','q','k',3),item(1,'z','k','q',3),item(2,'z','k','k',3)):
            with self.assertRaises(ValueError):
                f.project(initial+[bad],proof)

    def test_no_current_status_or_inferred_hidden_object(self):
        rows = [item(3,'p','k','k',1),item(4,'x','k','k',2),item(5,'y','k','k',3)]
        proof = {(v,'k','k','s'):('flow',True) for v in ('p','x')}
        self.assertEqual(f.project(rows,proof)[0],['outside','flow','flow'])
        self.assertEqual(f.project(rows,proof,{'x'})[0],['outside']*3)
        changed = [rows[0],item(4,'x','k','z',2,status=400)]
        self.assertEqual(f.project(changed,proof)[0],['outside','flow'])
        for x in (item(4,'x','k','k',1),item(4,'x','k','k',2,method='POST'),
                  item(4,'x','k','k',2,service='different'),item(4,'x','other','other',2)):
            self.assertEqual(f.project([rows[0],x],proof)[0],['outside']*2)

    def test_refine_only_when_q5_already_possible(self):
        c = Counter()
        for mask,q in [(1,0),(32,5),(3,0),(63,5),(34,1),(33,3)]:
            f.trial(c,mask,q)
        self.assertEqual(c,dict(n=6,change=3,gained=1,introduced=1,already_excluded=1))


class Aggregate(unittest.TestCase):
    def test_totals_and_edges(self):
        d = f.read('flow179')
        self.assertEqual((d['forecasts178'],d['forecasts141']),(f.s.PIN,f.prev.PIN))
        ph = d['phases']
        self.assertEqual(Counter(ph['flow'])+Counter(ph['other']),ph['ablation'])
        self.assertEqual(ph['flow'],dict(q0=3,q1=1,q5=65))
        self.assertEqual(ph['flow/ordered'],dict(q1=1,q5=68))
        self.assertEqual(ph['flow'],ph['reset/flow'])
        self.assertEqual(ph['other'],ph['reset/other'])
        self.assertEqual(d['counts']['transfer_difference'],0)
        self.assertEqual(d['counts']['client_regular'],0)
        self.assertEqual(d['linkage'],dict(changes=1150,same_tick_new_key=128))
        self.assertEqual(d['previous']['141/changed'],{'flow/q5':6,'outside/q5':6})
        self.assertEqual(sum(r['selected'] for r in d['by_run'].values()),470)
        self.assertEqual(sum(r['requests'] for r in d['by_run'].values()),6088)
        self.assertEqual(sum(r.get('flow/q5',0)>0 for r in d['by_run'].values()),4)
        self.assertIsNone(d['delivery_ns'])
        self.assertIsNone(d['field_validation'])

    def test_frozen_intersections(self):
        d = f.read('flow179')
        for mode,visible,errors in [('clean',69,3),('single',61,1),('bursts',63,2)]:
            for variant in ('repeat','active'):
                key = mode+'/'+variant
                a = d['trial'][key+'/primary']
                b = d['trial'][key+'/ordered']
                self.assertEqual(a,dict(n=visible,change=errors+1,already_excluded=0,
                                        gained=1,introduced=errors))
                self.assertEqual(b,dict(n=visible,change=errors+1,already_excluded=0,
                                        gained=errors+1,introduced=0))
                self.assertEqual(a['change'],sum(d['changed_per_run'][key].values()))
                cells = [d['visible_selection'][key+'/'+q] for q in ('q0','q1','q5')]
                self.assertEqual(sum(cell['n'] for cell in cells),visible)
                self.assertEqual(sum(cell['can_narrow_q5'] for cell in cells),a['change'])
                self.assertEqual(d['full_selection'][key+'/other/q3']['n'],309)
                self.assertEqual(d['full_selection'][key+'/flow/q5']['n'],65)
