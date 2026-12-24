"""Fictional interval boundaries and clock order for the 117 diagnostic."""
from collections import defaultdict, Counter
from decimal import Decimal
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import latency117 as v
from latency117 import MS


def sample(start,stop,records):
    d=defaultdict(Counter)
    v.accumulate(d,records,start*MS,stop*MS,[x+1 for x in v.CUTS])
    return d


class TestLatency(unittest.TestCase):
    def test_change_at_request_is_invisible_to_request(self):
        z=sample(200,280,{'any':(200*MS,1),'direct_agent':(200*MS,1)})
        self.assertEqual(z['first_use_cut']['none'],1)
        self.assertEqual(z['first_use']['no_agent'],0)
        self.assertEqual(z['first_use_processed']['none'],1)
        self.assertEqual(z['first_joint_cut']['no_agent'],0)
        self.assertEqual(z['first_request']['no_agent'],0)

    def test_change_at_use_belongs_to_new_interval(self):
        early=sample(160,225,{'any':(161*MS,0)})
        late=sample(225,251,{'any':(225*MS,1)})
        self.assertEqual(early['coverage']['first_use'],0)
        self.assertEqual(late['coverage']['first_use'],1)
        self.assertEqual(late['first_use']['none'],1)
        self.assertEqual(late['coverage']['first_joint'],0)

    def test_fractional_origin_excludes_prior_event(self):
        rows=[(10,11,0,'auth',0),(11,12,0,'flow',1),(12,13,0,'http',2)]
        fresh,old=v.partition(rows,Decimal('10.5'),13)
        self.assertEqual(old,[(11,0,'auth',0)])
        self.assertEqual(fresh,[(12,0,'flow',1)])

    def test_processing_finishes_at_use(self):
        stamps={'any':(15,0),'direct_legit':(15,0)}
        self.assertEqual(v.count(stamps,20,[20])['no_legit'],0)
        self.assertEqual(v.count(stamps,20,[21])['no_legit'],1)
        self.assertEqual(v.count(stamps,15)['none'],1)

    def test_new_client_return_may_ack_old_operation(self):
        lookup=({('client',8):'client_agent'},{8:(4,7)})
        t=v.earliest([(60,2,'client',8)],[],10,lookup)
        c=v.count(t,61)
        self.assertEqual((c['old_return'],c['no_agent'],c['no_same_agent']),(1,0,1))
        self.assertEqual(c['other_present_no_legit'],1)

    def test_internal_is_not_direct(self):
        c=v.count({'any':(20,0),'internal':(20,0),'auth':(30,0)},31)
        self.assertEqual((c['unassigned_only'],c['no_agent'],c['no_legit']),(1,1,1))

    def test_ambiguous_role_is_separate(self):
        c=v.count({'any':(5,0),'direct_ambiguous':(5,0)},10)
        self.assertEqual((c['no_agent'],c['none_even_ambiguous_agent']),(1,0))
        self.assertEqual(c['other_present_no_agent'],0)

    def test_interval_without_a_grid_has_end(self):
        d=sample(211,219,{'any':(216*MS,1)})
        self.assertEqual((d['coverage']['intervals'],d['coverage']['first_use'],d['end']['any']),(1,0,1))

    def test_request_at_right_edge_uses_preceding_interval(self):
        z=sample(190,200,{'any':(198*MS,0)})
        self.assertEqual((z['first_request']['any'],z['first_use']['n']),(1,0))

    def test_last_cut_has_no_associated_use(self):
        z=sample(23990,24000,{'any':(23991*MS,476)})
        self.assertEqual((z['first_request']['any'],z['first_use']['n']),(1,0))

    def test_disallow_repeated_unmerged_phase(self):
        with self.assertRaises(ValueError):
            list(v.intervals(([0,1,2],[0,0,1])))

    def test_no_reentry(self):
        ref=([1,3,7,v.STOP+8],[1,2,1,0])
        self.assertEqual(list(v.intervals(ref)),[(0,1,3,1),(1,3,7,2),(2,7,v.STOP,1)])

    def test_deadline_truncated_at_next_interval(self):
        z=sample(210,330,{'any':(340*MS,3)})
        self.assertEqual((z['by250']['none'],z['coverage']['shorter_250']),(1,1))
        y=sample(210,510,{'any':(460*MS,6)})
        self.assertEqual((y['by250']['none'],y['end']['any']),(1,1))

    def test_first_joint_need_not_be_first_use(self):
        z=sample(214,300,{'any':(233*MS,1)})
        self.assertEqual(z['first_use']['none'],1)
        self.assertEqual(z['first_joint_cut']['any'],1)

    def test_complete_record_uses_occurrence_and_strict_boundary(self):
        r=dict(events=[dict(source='http',occurred_s=.25)],clients=[])
        data=list(v.original(r,([0,200*MS],[1,2]),({('http',250*MS):'direct_agent'},{})))
        self.assertEqual((data[0][1]['no_agent_50'],data[0][1]['no_agent_100']),(1,0))

if __name__=='__main__':
    unittest.main()
