import unittest

from phase_request_task_sources import Attribution, Task, Observation, EMPTY, UNKNOWN


class Example:
    """A fixed predictor sensitive to the last two completed operations."""
    def infer(self,history,*op):
        if history is None:
            return UNKNOWN
        return (1,1) if len(history)>=2 else (2,2)


class TwoSources(unittest.TestCase):
    def setUp(self):
        self.jobs = (Task('s','left',1),Task('s','right',7))
        self.a,self.b = self.jobs

    def play(self,sources):
        est = Attribution(Example(),self.jobs)
        results = []
        for i,(l,r) in enumerate(sources):
            name = str(i)
            results.append(est.begin(i,Observation(name,'GET',1,2,l,r)))
            self.assertTrue(est.close(((name,l,r,200),)))
        return results

    def test_residual_disagreement_after_agreement(self):
        a,b = self.jobs
        ans = self.play([(a,a),(a,b),(a,a)])[-1]
        self.assertEqual(ans.claim,(1,1))
        self.assertEqual(ans.endpoint,(2,2))
        self.assertEqual(ans.possible,(3,3))

    def test_moving_fault_limits_union(self):
        a,b = self.jobs
        clean = self.play([(a,a)]*3)[-1]
        mixed = self.play([(b,a),(a,b),(a,a)])[-1]
        self.assertEqual(clean.possible,(1,1))
        self.assertEqual(mixed.possible,(2,2))

    def test_unavailable_alias_and_close_in_order(self):
        e = Attribution(Example(),self.jobs)
        self.assertEqual(e.begin(2,Observation('q','GET',1,2,None,None)),EMPTY)
        ans = e.begin(2,Observation('r','GET',1,2,self.a,None))
        self.assertEqual(ans.claim,(2,2))
        self.assertEqual(ans.possible,UNKNOWN)
        self.assertTrue(e.close((('r',self.a,self.a,200),('q',self.a,self.a,404))))
        self.assertEqual(e.begin(3,Observation('t','POST',0,1,self.a,self.a)).claim,(1,1))

    def test_reject_foreign_job_or_mismatched_closure(self):
        a,b = self.jobs
        e = Attribution(Example(),self.jobs)
        e.begin(1,Observation('x','GET',1,2,a,b))
        self.assertFalse(e.close((('x',b,b,200),)))
        self.assertEqual(e.begin(2,Observation('y','GET',1,2,a,a)),EMPTY)
        e = Attribution(Example(),self.jobs)
        self.assertEqual(e.begin(1,Observation('z','GET',1,2,a,b._replace(session='else'))),EMPTY)
        self.assertTrue(e.failed)

    def test_old_nonunique_or_repeated_job_rejected(self):
        with self.assertRaises(ValueError):
            Attribution(Example(),(self.a,self.a))
        e = Attribution(Example(),self.jobs)
        s = Observation('x','GET',1,2,self.a,self.a)
        e.begin(0,s)
        self.assertEqual(e.begin(0,s),EMPTY)
        self.assertTrue(e.failed)


if __name__=='__main__':
    unittest.main()
