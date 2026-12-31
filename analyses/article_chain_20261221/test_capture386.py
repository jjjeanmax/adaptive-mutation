"""Synthetic edge cases for passive workflow normalization."""
from pathlib import Path
import sys
import unittest
sys.path.insert(0,str(Path(__file__).resolve().parent))
import capture386 as c


class Analysis(unittest.TestCase):
    def test_summary_is_not_status(self):
        r=c.summary({1,2},{1:'absent',2:'matched'},
                    {2:dict(clean=True,prior_finish=False,version=True,initiator=True,novel=None,
                            distinct_actor=2,distinct_version=0,possible_peers=1)})
        self.assertEqual((r['n'],r['steps'],r['counts']['prior_finish'],r['unknown_novel']),(2,1,0,1))

    def test_delay_and_censoring(self):
        a=c.Change(c.TARGET,1,8,c.EVENT,'branch','revision')
        catalog={1:c.Registration(1,c.CI,a,4*c.NS),2:c.Registration(2,c.CLEAN,a,15*c.NS)}
        jobs={1:(300,c.Execution(c.TARGET,1,1,11),('one',))}
        stop=c.Finish(c.Execution(c.TARGET,2,1,12),120*c.NS,True)
        run=lambda delay,records:c.evaluate(catalog,jobs,records,delay)[1]
        self.assertTrue(run(178,[stop])['prior_finish'])
        self.assertFalse(run(179,[stop])['prior_finish'])
        self.assertFalse(run(284,[stop])['clean'])
        self.assertTrue(run(283,[])['clean'])
        self.assertFalse(run(0,[])['prior_finish'])
        self.assertEqual(run(0,[c.Finish(stop.execution,400*c.NS,True)]),run(0,[]))

    def test_absence_and_duplicates(self):
        row={'name':c.STEP,'conclusion':'success','started_at':'2026-12-26T14:00:00Z'}
        job=dict(id=14,run_id=1,steps=[row])
        self.assertEqual(c.publication([job])[1],'matched')
        self.assertEqual(c.publication([job,job])[1],'multiple')
        self.assertEqual(c.publication([dict(job,steps=[dict(row,conclusion='skipped')])])[1],'absent')


if __name__=='__main__':
    unittest.main()
