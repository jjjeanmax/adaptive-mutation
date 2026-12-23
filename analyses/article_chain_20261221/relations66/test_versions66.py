from copy import deepcopy
import unittest

from versions66 import FailureAware, History, ALL, answer


class HistoryTests(unittest.TestCase):
    def setUp(self):
        self.k=list('abcdefg')
        self.h=History(self.k,4)

    def test_receipt_does_not_move(self):
        r=answer(['q0'],'compatible')
        self.h.push(self.k,5,r)
        later=self.h.push(self.k,10,r)
        self.assertEqual((later['first_unchanged'],later['last_received']),(5,10))
        self.assertFalse(later['automatic_defender_action_authorized'])

    def test_correction_and_return(self):
        for t,ph in [(5,['q1','q3']),(6,['q3']),(7,['q1','q3']),(8,['q3'])]:
            r=self.h.push(self.k,t,answer(ph,'compatible'))
            self.assertEqual(r['first_unchanged'],t)

    def test_reason_change_resets(self):
        r=answer(['q0','q5'],'uncertain_assignment')
        self.h.push(self.k,5,r)
        self.assertEqual(self.h.push(self.k,6,dict(r,reason='compatible'))['first_unchanged'],6)

    def test_lost_scope(self):
        r=answer(['q0'],'compatible')
        for k,t,msg in [(list('abcdefh'),7,r),(self.k,5,r),(self.k,6,r),
                        (self.k,7,dict(r,automatic_defender_action_authorized=True)),
                        (self.k,7,dict(r,phases=['q0','q0'])),(self.k,7,None)]:
            h=History(self.k,4)
            h.push(self.k,6,r)
            self.assertIsNone(h.push(k,t,msg)['first_unchanged'])
            self.assertIsNone(h.push(self.k,9,r)['first_unchanged'])
        self.h.close()
        self.assertIsNone(self.h.push(self.k,9,r)['first_unchanged'])


class DomainTests(unittest.TestCase):
    def setUp(self):
        k=list('k123456')
        self.p=dict(attempt=k,accounts=list('ABC'),cut=4,
                    request=dict(read='page',destination='C'),
                    events=[dict(attempt=k,source=s,version=1,received=2,value=v)
                            for s,v in [('notice',None),('budget',['A','B']),('route',['A','C'])]])
        self.g=dict(attempt=k,allowed=['A','B'],version=1,received=3)
        self.msg=dict(attempt=k,source='relations',values=[False,False,False,True],at=5)

    def test_uncertainty(self):
        o=FailureAware(self.p,self.g)
        o.accept(self.msg,6)
        self.assertEqual(o.decide()['phases'],list(ALL))
        for g in [self.g,None,dict(self.g,received=4),dict(self.g,version=2)]:
            o=FailureAware(self.p,g,exercise=True)
            o.accept(self.msg,6)
            self.assertEqual(o.decide()['phases'],['q0','q5'])

    def test_single_fault_premise(self):
        for dest,expected in [('A',['q0','q5']),('B',['q0','q5']),('C',['q5'])]:
            p=deepcopy(self.p)
            p['request']['destination']=dest
            o=FailureAware(p,self.g,exercise=True,at_most_one=True)
            o.accept(self.msg,6)
            self.assertEqual(o.decide()['phases'],expected)
            self.assertFalse(o.decide()['automatic_defender_action_authorized'])

    def test_expired_evidence(self):
        for g in [None,dict(self.g,received=4),dict(self.g,attempt=list('k123457'))]:
            o=FailureAware(self.p,g,exercise=True,at_most_one=True)
            o.accept(self.msg,6)
            self.assertEqual(o.decide()['phases'],['q0','q5'])
            o.accept(self.msg,7)
            self.assertEqual(o.decide()['phases'],list(ALL))


if __name__=='__main__':
    unittest.main()
