"""Only synthetic tokens and the aggregate. No archive or fitted model required."""
import json
import unittest

import prefix177 as x
from phase_request_series import Intake, Query, Link


def item(i,svc,obj,old='k',new='k',method='GET'):
    q = Query(str(i),old,obj,method)
    return i,Intake(q,svc),Link(q.request,new)


class Projection(unittest.TestCase):
    def test_permutation_and_rotation_at_same_tick(self):
        batch = [item(0,5,8),item(1,7,9,'k','m'),item(2,8,7,'m','m')]
        nxt = [item(3,5,8,'m','m')]
        a = x.prefixes([(1,batch),(3,nxt)],{2,3})
        self.assertEqual(a,x.prefixes([(7,batch[::-1]),(9,nxt)],{2,3}))
        self.assertEqual(a[0][0]['s2'],a[1][0]['s2'])
        self.assertFalse(a[2][1])
        self.assertTrue(a[3][1])
        self.assertEqual(a[2],x.prefixes([(1,[item(0,8,7)])],{0})[0])

    def test_ambiguous_orders_and_no_current_response(self):
        a,b = item(0,1,1),item(1,2,2,method='POST')
        pending = item(2,1,1)
        result = x.prefixes([(1,[a,b]),(2,[pending])],set())
        self.assertEqual(len(result[2][0]['s2']),2)
        self.assertEqual(result,x.prefixes([(1,[b,a]),(2,[item(2,1,1,new='other')])],set()))

    def test_lost_object_never_enters_history(self):
        def replay(secret):
            return x.prefixes([(1,[item(0,1,1)]),(2,[item(1,1,secret)]),(3,[item(2,1,2)])],{1,2})
        self.assertEqual(replay(2),replay(3))
        self.assertFalse(replay(2)[2][1])
        self.assertTrue(replay(1)[1][1])
        self.assertEqual(replay(1)[2][0]['o3'],replay(2)[2][0]['o3'])
        self.assertNotEqual(replay(1)[2][0]['h3'],replay(2)[2][0]['h3'])

    def test_single_feasible_repeat_is_sufficient(self):
        groups = [(1,[item(0,1,1),item(1,2,2)]),(2,[item(2,3,3)]),(3,[item(3,1,1)])]
        result = x.prefixes(groups,{3})
        self.assertTrue(result[3][1])
        self.assertEqual(len(result[3][0]['o3']),2)

    def test_pseudonym_and_time_invariance(self):
        def run(a,b):
            return x.prefixes([(a,[item(0,a,b)]),(a+2,[item(1,a,b)]),
                               (a+3,[item(2,b,b)])],{1})
        self.assertEqual(run(1,2),run(89,11))

    def test_published_counts(self):
        doc = json.loads((x.HERE/'prefix177.json').read_bytes())
        self.assertEqual(doc['pins'],x.PINS)
        for mode,affected,errors in (('single',249,1),('bursts',370,8)):
            d = doc['results'][mode]
            self.assertEqual(d['pairs_overlap']['s2'],{'disjoint':24})
            self.assertEqual(d['pairs_scores']['observed']['right_right'],0)
            self.assertEqual(sum(r['n'] for r in d['new_exclusions'].values()),errors)
            self.assertEqual(d['other_families']['o3']['q1_correct_interior_other'],24)
            self.assertEqual(d['other_families']['o3']['affected_right_q1'],affected)
            self.assertEqual(d['other_families']['o7']['matched_other'],12)


if __name__=='__main__':
    unittest.main()
