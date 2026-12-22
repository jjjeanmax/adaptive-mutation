"""Defensive interpretation of cumulative calls when the map changes mid-operation."""
import unittest

from . import test_lineage_receipt as cuts, test_task_lineage as v
from .secondary_controls import use_signature


def mapping(batch,endpoint):
    return next(x for x in v.find(batch,'map')['items'] if x['endpoint']==endpoint)


class MapTests(unittest.TestCase):
    def test_change_at_either_endpoint_blocks_reinterpretation(self):
        for p in v.PHASES:
            for field in ('src','dst'):
                a,b = cuts.cuts(p)
                endpoint = v.find(a,'client')['items'][0][field]
                mapping(a,endpoint)['zone'] = 'earlier'
                _,_,obs,view = cuts.stream(a,b)
                self.assertEqual(view['reason'],'endpoint_changed_in_operation',(p,field))
                self.assertEqual(view['phases'],list(v.PHASES))
                self.assertIsNone(view['valid_until_ns'])
                self.assertIsNone(use_signature(obs, a[0]['body']['operation_id'],11,1))
                ids = {e['evidence_id'] for e in a+b if e['source_id']=='map'}
                self.assertEqual(len(ids),2)
                self.assertTrue(ids <= set(view['evidence_ids']))
                v.feed(obs,v.sample(p,2),19)
                self.assertEqual(obs.decide(20)['phases'],[p])

    def test_external_flag_late_partial_and_causal_cutoff(self):
        a,b = cuts.cuts('q1')
        old = next(e for e in a if e['source_id']=='map')
        old['body']['complete'] = False
        mapping(a,'rim')['external'] = False
        obs = v.TaskPhaseObserver(v.KEY,v.SOURCES,measured_work=True)
        v.feed(obs,[a[0]],3)
        v.feed(obs,b,12)
        v.feed(obs,[old],13)
        first = obs.decide(13)
        self.assertEqual(first['phases'],['q1'])
        self.assertEqual(obs.decide(14)['phases'],list(v.PHASES))
        self.assertNotIn(old['evidence_id'],first['evidence_ids'])

    def test_unrelated_move_does_not_invalidate_active_operation(self):
        a,b = cuts.cuts('q4')
        mapping(b,'rim')['zone'] = 'another'
        _,_,_,view = cuts.stream(a,b)
        self.assertEqual(view['phases'],['q4'])
