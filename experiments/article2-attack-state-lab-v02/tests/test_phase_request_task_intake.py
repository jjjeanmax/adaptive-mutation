import unittest

from phase_request_task_intake import (Task, TaskStream, TaskModel, Receipt, Intake, GAP, UNKNOWN, ALL)
from phase_request_handler_history import WIDTH, COUNT


def stub():
    # A tiny inert decision table for branching on the current verb.
    return TaskModel(dict(phase=[[0,1,1,2],[-1,1000000,0,0,0,0,0],[-1,0,0,0,0,0,1000000]],
                          owner=[[-1,500000,500000]],threshold=50,cuts=[50]*6,
                          lookup=[ALL]+[1]*(COUNT-1)))


def bound(name,who,at=1):
    r = Receipt(name,who,at)
    return Intake(name,'GET',5,1,r,r)


class Stream(unittest.TestCase):
    def setUp(self):
        self.model = stub()
        self.st = TaskStream(self.model,'s')
        self.a,self.b = Task('s','a',1),Task('s','b',3)
        self.assertTrue(self.st.start(self.a))
        self.assertTrue(self.st.start(self.b))
        self.q,self.r = bound('x',self.a),bound('y',self.b)

    def test_isolation_and_reverse(self):
        r = self.r._replace(method='POST')
        self.assertEqual(self.st.issue(2,(self.q,r)),((1,1),(32,32)))
        self.assertTrue(self.st.finish('y',self.b,409))
        self.assertEqual(self.st.history(self.b,2),())
        self.assertFalse(self.st.finish('y',self.b,201))
        self.assertFalse(self.st.finish('x',self.b,200))
        self.assertTrue(self.st.finish('x',self.a,200))
        self.assertTrue(self.st.close())
        self.assertEqual(self.st.history(self.a,2),((0,1,5*COUNT+1),))
        self.assertEqual(self.st.history(self.b,2),((1,2,5*COUNT+1),))
        self.assertEqual(self.st.history(self.a,GAP+3),())

    def test_bad_evidence_only_uncertain(self):
        for other in (None,Receipt('x',self.b,1),Receipt('x',self.a,3),
                      Receipt('z',self.a,1),Receipt('x',self.a._replace(generation=True),1),
                      Receipt('x',self.a._replace(session='elsewhere'),1)):
            st = TaskStream(self.model,'s')
            st.start(self.a)
            st.start(self.b)
            self.assertEqual(st.issue(2,(self.q._replace(secondary=other),self.r)),(UNKNOWN,(1,1)))
            self.assertTrue(st.finish('x',self.a,None))
            self.assertTrue(st.finish('y',self.b,201))
            self.assertTrue(st.close())
            self.assertEqual(st.history(self.a,2)[0][1],0)

    def test_old_completion_rejected_after_retirement(self):
        self.st.issue(1,(self.q,))
        self.assertTrue(self.st.retire(self.a))
        self.assertFalse(self.st.finish('x',self.a,200))
        self.assertFalse(self.st.close())
        self.assertEqual(self.st.issue(5,(self.r,)),(UNKNOWN,))

    def test_generations(self):
        self.assertTrue(self.st.retire(self.b))
        self.assertFalse(self.st.start(self.b))
        new = self.b._replace(generation=4)
        self.assertTrue(self.st.start(new))
        self.assertEqual(self.st.issue(1,(self.r,)),(UNKNOWN,))
        self.assertFalse(self.st.finish('y',self.b,201))
        self.assertTrue(self.st.finish('y',new,201))
        self.assertTrue(self.st.close())
        self.assertFalse(self.st.start(self.a._replace(session='other')))
        self.assertEqual(self.st.issue(2,(self.r,)),(UNKNOWN,))

    def test_queued_requests_without_closing_do_not_wait(self):
        self.st.issue(1,(self.q,))
        self.assertEqual(self.st.issue(2,(self.r,)),(UNKNOWN,))
        self.assertFalse(self.st.finish('x',self.a,200))
        self.assertTrue(self.st.broken)

    def test_same_task_order_and_cold_neighbour(self):
        q = bound('z',self.a)._replace(method='POST')
        self.st.issue(1,(self.q,q))
        self.st.finish('z',self.a,200)
        self.st.finish('x',self.a,404)
        self.assertTrue(self.st.close())
        self.assertEqual([x[:2] for x in self.st.history(self.a,1)],[(0,2),(1,1)])
        self.assertEqual(self.st.issue(2,(self.r,)),(UNKNOWN,))

    def test_direct_and_prepared_same_no_history(self):
        for hist in (None,(),((0,1,1),)):
            for op,pair in self.model.prepare(hist,3).items():
                self.assertEqual(pair,self.model.infer(hist,*op))
        self.assertEqual(self.model.infer((),'GET',1,0),UNKNOWN)
        self.assertEqual(self.model.infer((),'GET',1,True),UNKNOWN)
        self.assertEqual(self.model.infer((),'POST',1,2),(32,32))


if __name__=='__main__':
    unittest.main()
