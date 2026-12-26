"""Exact change times, simultaneous calls, run endings, and ambiguity."""
import unittest
from types import SimpleNamespace
import handover195 as h
import score195 as s
import score195b as b
from phase_request_change import Estimate, Signal


class Score(unittest.TestCase):
    def setUp(self):
        rec = dict(observation_end_s=5, truth=[
            dict(time_s=t,state=q) for t,q in [(0,0),(2,1),(4,0),(6,2)]],
            episodes=[dict(started_s=0.5,ended_s=4)])
        item = SimpleNamespace(query=SimpleNamespace(before='key'))
        self.groups = [(t, ((i,item,None),)) for i,t in enumerate((1,2,3,4))]
        self.inputs = rec, [(True,s.clock(t),q,t==2)
                            for t,q in ((1,0),(2,1),(2.1,1),(3,1))], self.groups
        self.timeline = s.Timeline(*self.inputs, False)

    def test_strict_order_and_half_open_cut(self):
        sig = Signal(1,1,2,1,2,True)
        self.assertEqual(self.timeline.assign(1,sig),('tie',1))
        self.assertEqual(self.timeline.assign(2,sig),('prompt',1))
        self.assertEqual(self.timeline.assign(3,sig),('late',1))
        self.assertEqual(self.timeline.assign(2,sig._replace(left=2,right=3)),
                         ('boundary',None))
        ordered = s.Timeline(*self.inputs, True)
        self.assertEqual(ordered.assign(2,sig),('boundary',None))
        self.assertEqual(ordered.assign(2,sig._replace(left=2,right=3)),('prompt',1))

    def test_same_observation_cannot_create_two_transitions(self):
        sig = Signal(1,1,2,1,2,True)
        obs = Estimate(signals=(sig,None,None,None,None))
        groups = [*self.groups[:2],(3, self.groups[2][1]*2), self.groups[3]]
        scores = b.count(self.timeline,[obs._replace(signals=(None,)*5),obs,obs,obs],groups)
        cell = scores['adjacent']
        self.assertEqual((cell['recognized'],cell['registered'],cell['duplicates'],
                          cell['simultaneous'],cell['invalid']),(1,1,2,1,0))
        self.assertEqual(self.timeline.total,2)
        self.assertEqual(self.timeline.registrations[2],0)

    def test_routine_and_multiple_and_wrong_direction(self):
        sig = Signal(1,1,2,2,1,True)
        self.assertEqual(self.timeline.assign(2,sig),('direction',None))
        x = self.timeline
        x.targets[2] = (False,(s.clock(2.1),1),0,0)
        self.assertEqual(x.assign(2,sig),('routine',None))
        x.targets[2] = (True,(s.clock(4),1),2,0)
        self.assertEqual(x.assign(2,sig),('multiple',None))

    def test_no_local_timing_import_for_another_registration(self):
        refs = [(1,2,'agent',0,2),(4,4,'agent',1,4),(5,5,'agent',1,5),(6,7,'agent',1,7)]
        change = SimpleNamespace(start=4,phase=1,calls=(1,2,3),prior=0)
        result = h.classify(change,refs,[(1,'delivered'),(2,'delivered'),
                                         (2,'closed'),(2,'delivered')])
        self.assertEqual((result['right'],result['joint'],result['any_joint'],
                          result['both'],result['both_local']), (1,0,1,1,0))
        change.calls = (1,)
        self.assertEqual(h.classify(change,refs,[])['empty'],1)
