from collections import Counter
import unittest

import prefix214 as m


def event(when,kind='auth',lane='lane',success=True):
    return dict(received_s=when/1e9,source=kind,success=success,
                server_session_after_id=lane,server_session_before_id='old',
                session_binding_status='actual_server_request_session')


class PrefixTests(unittest.TestCase):
    def test_strictly_prior_and_window_edge(self):
        tick = 2*m.LIMIT
        for dt,want in [(0,(0,0,None)),(-1,(0,0,None)),(1,(0,1,1)),
                        (m.LIMIT,(0,1,m.LIMIT)),(m.LIMIT+1,(1,0,m.LIMIT+1))]:
            self.assertEqual(m.observations([event(tick-dt)],tick,'lane'),want)

    def test_scope_and_trust(self):
        unrelated = [event(1,lane='other'),event(1,kind='http'),event(1,success=False),
                     {**event(1),'session_binding_status':'unverified'}]
        self.assertEqual(m.observations(unrelated,2*m.LIMIT,'lane'),(0,0,None))
        self.assertEqual(m.observations([event(1)],2*m.LIMIT,'old'),(0,0,None))

    def test_order_and_duplicates(self):
        tick = 2*m.LIMIT
        data = [event(3),event(2),event(3),event(1,'flow')]
        self.assertEqual(m.observations(data,tick,'lane'),(3,0,tick-3))
        self.assertEqual(m.observations(data[::-1],tick,'lane'),(3,0,tick-3))

    def test_missing_is_not_a_positive_marker(self):
        # The unconstrained oracle could spend one q0 error to declare q1.
        rows = [(99,0,0,0,0,0,0,0),(0,90,0,0,0,0,0,0),(1,10,0,0,0,10,0,0)]
        self.assertEqual(m.old.assess(rows)['maxima']['archive']['first_q1'],10)
        self.assertEqual(m.exact(rows,2)['first_q1'],0)

    def test_budget_and_matched_prior_records(self):
        prior = m.old.c.read('limits205')['results']
        counts = {0:Counter({0:1,1:6,5:5}),1:Counter({0:1,1:9,5:8}),
                  3:Counter({1:5,5:5})}
        for view,base in [('second_only',9),('remember_first',10)]:
            data = prior[view+'/with_check']
            mixed = data['mixed']
            outside = [r for r in mixed if r[4]==0]
            pure = [n-sum(r[j] for r in mixed) for j,n in enumerate(data['totals'])]
            # Keep disjoint pure cells of different true classes.
            outside += [[n if (j in (1,5))==q1 else 0 for j,n in enumerate(pure)]
                        for q1 in (True,False)]
            def best(population,mask):
                rows = m.split(outside,counts,population,mask)
                return m.exact(rows,len(outside))
            for mask in m.BITS.values():
                self.assertEqual(best((36,56,36),mask)['first_q1'],base)
            for x in range(7):
                row = best((122,6-x,x),3)
                self.assertEqual(row['first_q1'],base+13)
                self.assertFalse(row['joint'])
                self.assertEqual(row['synthetic_second'],0)
            for x in range(8):
                self.assertLess(best((121,7-x,x),3)['first_q1'],23)
            self.assertEqual(best((0,128,0),3)['first_q1'],base+5)
            self.assertEqual(best((128,0,0),1)['first_q1'],base+13)
            self.assertEqual(best((128,0,0),2)['first_q1'],base+5)

    def test_published_results(self):
        d = m.old.c.read('prefix214')
        self.assertEqual(sum(r['first_q1'] for r in d['observed'].values()),18)
        self.assertEqual(d['all_first_without_recent_event'],28)
        self.assertIsNone(d['external_incidents'])
        self.assertIsNone(d['task_continuity'])
        self.assertEqual(d['limits'],[216,38,25,25,6,1,6,6])
        self.assertTrue(all(not r['joint'] for r in d['archive_constrained_maxima'].values()))
        self.assertEqual(d['archive_constrained_maxima']['remember_first/matched/both']['first_q1'],10)
