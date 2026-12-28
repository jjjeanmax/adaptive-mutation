import json
import unittest
from capture289e import DEST, ms
from score289e import SCORES, Timeline, prefix, retrospective, score


class PublicJobs(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(DEST.read_text('utf8'))
        self.jobs = self.data['jobs']
        self.early = [ms(p[0]) for p in self.data['receipts']]
        self.late = [ms(p[1]) for p in self.data['receipts']]

    def test_saved(self):
        self.assertEqual(score(self.data),json.loads(SCORES.read_text('utf8')))

    def test_retry_omission_changes_candidate(self):
        pool = [j for j in self.jobs if j['run'] in self.data['created_day']]
        for at in self.early:
            self.assertEqual(retrospective(pool,at,'started'),{(25691781302,1)})
            self.assertEqual(retrospective(pool,at,'active'),set())
            self.assertEqual(retrospective(self.jobs,at,'active'),{(25613093674,4)})

    def test_missing_stop_keeps_older_candidates(self):
        out = prefix(self.jobs,self.late,'active',0,True)
        self.assertTrue(all(len(v)>1 for v in out.values()))

    def test_future_stop_change_cannot_alter_earlier_snapshot(self):
        alternate = [dict(j,closed='2026-05-12T00:00:00Z') if ms(j['closed'])>max(self.early)
                     else j for j in self.jobs]
        self.assertEqual(prefix(self.jobs,self.early,'active',0,False),
                         prefix(alternate,self.early,'active',0,False))

    def test_boundaries_not_proven(self):
        at = ms(self.jobs[0]['active'])
        for t in (at,ms(self.jobs[0]['closed'])):
            self.assertIsNone(prefix(self.jobs,[t],'active',0,False)[t])
            self.assertIsNone(retrospective(self.jobs,t,'active'))

    def test_no_resurrection(self):
        state = Timeline()
        state.update(0,1,True)
        state.update(5,1,False)
        self.assertEqual(state.snapshot(6),set())
        for record in ((6,1,True),(6,2,False),(1,3,True)):
            with self.assertRaises(ValueError):
                state.update(*record)

    def test_utc_only(self):
        for value in ('2026-05-11T12:05:00','2026-05-11T12:05:00.00123Z'):
            with self.assertRaises(ValueError):
                ms(value)

    def test_control_lag_longer_than_entire_first_task(self):
        jobs = [j for j in self.jobs if j['run']==25613093674 and j['attempt']==4]
        self.assertEqual(len(jobs),1)
        result = prefix(jobs,self.early,'active',300000,False)
        self.assertTrue(all(value==set() for value in result.values()))


if __name__=='__main__':
    unittest.main()
