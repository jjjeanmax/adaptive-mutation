import json
from pathlib import Path
import sys
import tempfile
import unittest
from dataclasses import replace

LAB = Path(__file__).resolve().parents[1]
sys.path.insert(0,str(LAB))

from workflow_fd_v2.continuous_v1 import Binding, ContinuousFD2, Enrollment, SCHEDULE, select_threshold
from workflow_fd_v2.study import digest


MODEL_PIN = 'd9e28ed5c6b90afba26416d107269d7ba617ad70305c1c5951b30812ea6d61b8'
POLICY_PIN = '419a29a29c419bfc89346865c99cb8d7be0638c3b2328d40074046b86f8baff8'
MEASURED = LAB/'workflow_fd_v2/measured'
MS = 1_000_000


def observation(ms, good=True):
    return {'lower_ns':ms*MS-1, 'received_ns':ms*MS,'ok':good,
            'a':1 if good else None,'b':1 if good else None,
            'a_progress':1 if good else None,'b_progress':1 if good else None}


class IssuanceTests(unittest.TestCase):
    def setUp(self):
        self.b = Binding('r',32,'a'*32,'b','CLOCK_MONOTONIC',2,3,100*MS)
        sid2 = 'c'*32
        reg = {'run_id':'r','boot':'b','clock':'CLOCK_MONOTONIC','registered_ns':1,
               'profile':'W5-linux-process-fd-position-v2',
               'groups':[{'group':32,'split':'TEST', 'sessions':[
                   {'sid':s,'tick_offsets_ns':list(SCHEDULE)} for s in (self.b.sid,sid2)]}]}
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name)/'registration.json'
        self.path.write_text(json.dumps(reg),encoding='utf-8')
        self.reg = Enrollment(self.path,digest(self.path))
        self.e = ContinuousFD2(MEASURED/'w5-model.json',MODEL_PIN,
                               MEASURED/'w5-continuous-policy-v1.json',POLICY_PIN)
        self.live = self.e.enroll(self.reg,self.b)

    def test_strict_prefix_repeated_tick_fresh_and_stale(self):
        self.live.receive(self.b,observation(115))
        a = self.live.decide(115*MS)
        self.assertEqual(a['point'],{'A':0,'B':0})
        self.assertEqual(a['reason'],'no_received_sample')
        self.assertEqual(a['measured_probability'],dict(A=None,B=None))
        with self.assertRaises(ValueError):
            self.live.decide(115*MS)
        b = self.live.decide(130*MS)
        self.assertEqual(b['decision_basis'],'fresh_w5')
        self.assertIsNone(b['assumed_prevalence'])
        self.assertAlmostEqual(b['measured_probability']['B'],0.6892283429594291,14)
        c = self.live.decide(145*MS)
        self.assertEqual(c['reason'],'stale_sample')
        self.assertEqual(c['age_ns'],30*MS)
        self.assertEqual(c['measured_probability']['B'],None)
        self.assertEqual(c['point']['B'],0)

    def test_bad_measurement_supersedes_good_and_origin_isolation(self):
        self.live.receive(self.b,observation(112))
        self.live.receive(self.b,observation(114,False))
        self.assertEqual(self.live.decide(115*MS)['reason'],'descriptor_sample_failed')
        with self.assertRaises(ValueError):
            self.live.receive(self.b,observation(114))
        with self.assertRaises(ValueError):
            self.live.receive(replace(self.b,pid_start=4),observation(130))
        with self.assertRaises(ValueError):
            self.e.enroll(self.reg,replace(self.b,sid='c'*32))
        other = self.e.enroll(self.reg,replace(self.b,sid='c'*32,pid=4))
        self.assertEqual(other.decide(115*MS)['reason'],'no_received_sample')
        with self.assertRaises(ValueError):
            self.e.enroll(self.reg,replace(self.b,pid=12))

    def test_every_registered_tick_issues_and_budget_failure_is_explicit(self):
        for offset in SCHEDULE:
            row = self.live.decide(self.b.origin_ns + offset)
            self.assertTrue(all(type(x) is int and x in (0,1) for x in row['point'].values()))
        with self.assertRaises(ValueError):
            self.live.decide(self.b.origin_ns+SCHEDULE[-1]+15*MS)
        impossible=select_threshold([('negative',0,1.),('positive',1,1.)],{'negative'})
        self.assertFalse(impossible['budget_feasible'])
        self.assertTrue(impossible['support_available'])
        self.assertEqual(impossible['policy_metrics']['false_sessions'],1)
        self.assertFalse(select_threshold([],set())['support_available'])

    def test_source_age_boundary_inclusive_and_missing_registration_failures(self):
        self.live.receive(self.b,observation(112))
        self.live.decide(115*MS)
        self.assertEqual(self.live.decide(130*MS)['decision_basis'],'fresh_w5')
        with self.assertRaises(ValueError):
            self.e.enroll(self.reg,replace(self.b,clock='wall'))
        with self.assertRaises(ValueError):
            Enrollment(self.path,'e'*64)
        with self.assertRaises(ValueError):
            ContinuousFD2(MEASURED/'w5-model.json',MODEL_PIN,
                          MEASURED/'w5-continuous-policy-v1.json','0'*64)


if __name__ == '__main__':
    unittest.main()
