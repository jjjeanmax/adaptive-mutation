"""Passive request history and invalidation tests. No network or original logs."""
import unittest
from phase_request_history import (
    Query, Completion, Histories, Estimate, HISTORY, ALL, LIMIT, VIEWS,
    applicable, predict, decide, features)


def q(seq, sid='a', resource=0, verb='GET'):
    return Query(str(seq),sid,resource,verb)


class HistoryTest(unittest.TestCase):
    def test_scopes_and_rotation(self):
        for view in VIEWS:
            model = Histories(view)
            model.commit(1,(Completion(q(1),'b',200),),complete=True)
            self.assertTrue(model.valid)
            self.assertIsNone(model.snapshot(2,q(2)))
            self.assertIsNone(model.snapshot(1,q(2,'b')))
            self.assertIsNone(model.snapshot(2,q(1,'b')))
            self.assertEqual(model.snapshot(2,q(2,'b'))[4][-1],view!='session')
            self.assertEqual(model.snapshot(2,q(2,'c'))[4][-1],view=='aggregate')

    def test_equal_times_and_resource_equality(self):
        a,b = q(1),q(2,'b')
        model = Histories('lineage')
        prior = model.snapshot(4,a)
        self.assertEqual(prior,model.snapshot(4,b))
        model.commit(4,(Completion(a,'a',200),Completion(b,'b',404)),complete=True)
        self.assertIsNone(model.snapshot(4,q(3)))
        self.assertNotEqual(model.snapshot(5,q(3)),model.snapshot(5,q(4,'b')))
        self.assertFalse(prior[4][-1])
        self.assertFalse(model.snapshot(5,q(3,'a',2))[4][-1])
        self.assertTrue(model.snapshot(5,q(3,'a',0))[4][-1])

    def test_observation_loss_preserves_server_binding(self):
        m = Histories('lineage')
        m.commit(0,(Completion(q(1),'a',200),),complete=True)
        m.commit(1,(Completion(q(2),'b',401,False),),complete=True)
        self.assertEqual(m.snapshot(2,q(3,'b')),features([(0,0)],q(3,'b')))
        self.assertIsNone(m.snapshot(2,q(3,'a')))
        m.commit(2,(Completion(q(3,'b'),'c',200),),complete=False)
        self.assertIsNone(m.snapshot(3,q(4,'c')))

    def test_reject_crossover_or_replay(self):
        for view in VIEWS:
            for other in (Completion(q(1,'x'),'x',200),Completion(q(2,'x'),'b',200),
                          Completion(q(2,'a'),'x',200),Completion(q(2,'b'),'a',200)):
                m = Histories(view)
                m.commit(1,(Completion(q(1),'b',200),),complete=True)
                m.commit(2,(other,),complete=True)
                self.assertFalse(m.valid)
                self.assertIsNone(m.snapshot(3,q(4,'b')))

    def test_unknown_for_malformed(self):
        for row in (None,Completion(q(0),'',200),Completion(q(0),'b',True),
                    Completion(q(0),'b',200,1),Completion(q(1,'x',False),'b',200),
                    Completion(q(1,'x',1,'BAD'),'x',200)):
            m = Histories('lineage')
            m.commit(1,(row,),complete=True)
            self.assertFalse(m.valid)
            self.assertEqual(predict([],0,m.snapshot(2,q(3))),Estimate())

    def test_bounded_prefix_and_renaming(self):
        a,b = Histories('lineage'),Histories('lineage')
        for i in range(HISTORY+1):
            x = q(i,'a',i)
            y = q(900+i,'b',i+70)
            self.assertEqual(a.snapshot(i,x),b.snapshot(i,y))
            a.commit(i,(Completion(x,'a',200),),complete=True)
            b.commit(i,(Completion(y,'b',200),),complete=True)
        self.assertEqual(len(a.log['a']),HISTORY)
        self.assertFalse(a.snapshot(300,q(500))[4][-1])

    def test_threshold_support_and_ties(self):
        self.assertEqual(decide((9,0,0,0,0,0),0),Estimate())
        self.assertEqual(decide((5,5,0,0,0,0),0)[:2],(ALL,ALL))
        counts = (0,0,0,53,0,47)
        self.assertEqual(decide(counts,530000).phases,8)
        self.assertEqual(decide(counts,530001)[:2],(ALL,8))
        table = [{(1,):counts},{(2,):(9,0,0,0,0,0)}]
        self.assertEqual(predict(table,530000,((1,),(2,))).phases,8)

    def test_use_at_owner(self):
        answer = Estimate(16,16)
        x = q(1)
        self.assertEqual(applicable(answer,x,x,7,9,10,live=True),16)
        for claim in (None,q(2),q(1,'b'),q(1,'a',2),q(1,'a',0,'POST')):
            self.assertEqual(applicable(answer,x,claim,7,9,10,live=True),ALL)
        self.assertEqual(applicable(answer,x,x,7,9,10,live=False),ALL)
        self.assertEqual(applicable(answer,x,x,7,9,7+LIMIT,live=True),ALL)
        self.assertEqual(applicable(answer,x,x,7,9,8,live=True),ALL)
        self.assertEqual(applicable(answer,x,x,7,9,7+LIMIT-1,live=True),16)


if __name__ == '__main__':
    unittest.main()
