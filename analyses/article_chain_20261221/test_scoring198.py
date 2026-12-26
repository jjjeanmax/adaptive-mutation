"""Small independent checks on the historical joins and worst-case counts."""
import unittest
from itertools import product
from predict198 import closures
from score198 import project, adverse
from deadline198 import budget


def sample(received,source,request,role='local',**kw):
    return dict(received_s=received, source=source, request_id=request, target=role,
                session_binding_status='actual_server_request_session',
                server_session_before_id='a', server_session_after_id='b',
                target_scope_id='unit', bytes=30, method='POST', status=200, **kw)


class Scoring198Test(unittest.TestCase):
    def test_only_closed_pairs_with_distinct_keys(self):
        events = [sample(0,'http','p','peer'),sample(1,'http','m'),
                  sample(1,'flow','m',downstream_request_id='p')]
        rows = list(closures(events))
        self.assertEqual(len(rows),1)
        self.assertEqual(rows[0][1]['m'].peer,'p')
        events[0]['status'] = 500
        self.assertIsNone(list(closures(events))[0][1]['m'].peer)
        events[0]['bytes'] += 1
        with self.assertRaises((ValueError, AssertionError)):
            list(closures(events))

    def test_future_peer_rejected(self):
        with self.assertRaises(KeyError):
            list(closures([sample(1,'http','m'),sample(1,'flow','m',downstream_request_id='p'),
                           sample(2,'http','p','peer')]))

    def test_forced_position_changes_both_or_neither(self):
        self.assertEqual(list(project([16,63,1],[63,16,1],'010')),
                         [(16,63),(16,16),(1,1)])
        for a,b in [(1,2),(17,63),(16,16)]:
            with self.assertRaises((ValueError,AssertionError)):
                list(project([a],[b],'1'))

    def test_one_late_answer_on_boundary(self):
        for n,right,first in ((405,324,276),(157,126,92)):
            v = budget(n,right,first)
            self.assertEqual(v['late_budget'],0)
            self.assertEqual(v['first_required'],first)
            self.assertEqual(v['later_required'],right-first)
            self.assertLess((right-1)*5,4*n)

    def test_bounds_attained_allowing_loss_or_inversion(self):
        for x,y,q in product(range(1,64),range(1,64),range(6)):
            truth = 1<<q
            stats = adverse(x,y,truth)
            self.assertEqual(stats['correct'],min(m==truth for m in (x,y,x|y)))
            self.assertEqual(stats['excluded'],max(not m&truth for m in (x,y,x|y)))
