import unittest

from phase_request_sink import estimate, Work, Operation, Commission, Sink
from phase_request_history import LIMIT


class SinkTests(unittest.TestCase):
    def setUp(self):
        self.op = Operation(Work('s','task',1,'r',1,5),'POST')
        self.plan = Commission(self.op,'local',1,1000)
        self.event = Sink(self.op,'local',3)
        self.base = (16,49,1,63)

    def test_only_widen_on_positive_match(self):
        masks = tuple(range(1,64))
        out = estimate(masks,self.op,2,self.plan,self.event,4,trusted=True)
        self.assertEqual(out.relation,'match')
        self.assertEqual(out.masks,tuple(v|1 for v in masks))

    def test_missing_does_not_confirm_or_exclude(self):
        for p,e,trust in ((self.plan,None,True),(None,self.event,True),
                          (self.plan,self.event,False),(self.plan,self.event,1)):
            out = estimate(self.base,self.op,2,p,e,4,trusted=trust)
            self.assertEqual(out,(self.base,'unbound'))
        conflict = self.event._replace(name='other')
        self.assertEqual(estimate(self.base,self.op,2,self.plan,conflict,4,trusted=True),
                         (self.base,'conflict'))

    def test_scope_and_operation(self):
        for key,wrong in zip(self.op.work._fields,('other','sib',2,'r2',2,6)):
            op = self.op._replace(work=self.op.work._replace(**{key:wrong}))
            event = self.event._replace(operation=op)
            self.assertEqual(estimate(self.base,self.op,2,self.plan,event,4,trusted=True).relation,
                             'unbound')
        with_bad_type = self.op._replace(work=self.op.work._replace(version=True))
        self.assertEqual(estimate(self.base,with_bad_type,2,self.plan,self.event,4,trusted=True).relation,
                         'unbound')

    def test_candidate_cannot_be_a_subsequent_observation(self):
        for at,order,seen,now in [(1,1,3,4),(2,1,2,4),(2,1,4,4),
                                  (2,1,5,4),(2,1,3,1000),(2,1,3,False)]:
            p = self.plan._replace(received=order)
            e = self.event._replace(observed=seen)
            self.assertEqual(estimate(self.base,self.op,at,p,e,now,trusted=True),
                             (self.base,'late'))
        p = self.plan._replace(expires=2*LIMIT)
        self.assertEqual(estimate(self.base,self.op,2,p,self.event,2+LIMIT,trusted=True),
                         (self.base,'late'))

    def test_malformed(self):
        out = estimate((0,64,True),self.op,2,self.plan,self.event,4,trusted=True)
        self.assertEqual(out.masks,(63,63,63))
        self.assertEqual(estimate(None,self.op,2,self.plan,self.event,4),((63,),'invalid'))
