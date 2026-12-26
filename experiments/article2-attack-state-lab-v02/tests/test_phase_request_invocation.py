import unittest

from phase_request_history import Query, LIMIT
from phase_request_invocation import (
    Completed, Intake, Invocation, InvocationPrefix, signature,
)

SCOPE = ('session','job',1)


def field(i):
    return Intake(Query(str(i),'a',i,'GET' if i<2 else 'POST'),0)


def receipt(i):
    t = 10*(i+1)
    event = Completed(SCOPE,str(i),'a','a',200,t+1)
    return event, event._replace(arrived=t+2)


def start(i):
    return Invocation(SCOPE,field(i),i+1,10*(i+1)-1)


def step(stream,i,marks=(),prior=None,verified=True,complete=True,mask=16,tick=None):
    return stream.issue(field(i),tick or 10*(i+1),mask,marks,
                        receipt(i-1) if prior is None else prior,
                        verified=verified,complete=complete)


class InvocationTests(unittest.TestCase):
    def make(self):
        s = InvocationPrefix(SCOPE,'a',[signature('POST',0,(('GET',200,0),))])
        self.assertTrue(step(s,0,(start(0),)).started)
        return s

    def test_new_work_never_proves_intent(self):
        for mask in range(1,64):
            s = self.make()
            self.assertTrue(step(s,1,(start(1),)).started)
            r = step(s,2,mask=mask)
            self.assertTrue(r.supported)
            self.assertEqual(r.phases,17 if mask==16 else mask)
            self.assertFalse(step(s,3).supported)

    def test_continuation_does_not_match_suffix(self):
        s = self.make()
        self.assertFalse(step(s,1).started)
        self.assertEqual(step(s,2).phases,16)

    def test_bad_launch_cannot_start(self):
        m = start(1)
        wrong = [m._replace(arrived=t) for t in (10,20,21,True)]
        wrong += [m._replace(scope=('session','job',True)),
                  m._replace(scope=('session','other',1)),start(0),
                  m._replace(field=field(1)._replace(service=1)),
                  m._replace(generation=3),m._replace(generation=2.0)]
        for marks in [(v,) for v in wrong]+[(m,m),[m],(None,)]:
            s = self.make()
            self.assertFalse(step(s,1,marks).started)
            self.assertEqual(step(s,2).phases,16)
        for kwargs in [dict(verified=False),dict(complete=False),dict(tick=19+LIMIT)]:
            self.assertFalse(step(self.make(),1,(m,),**kwargs).started)

    def test_prior_receipts_and_gaps(self):
        e,r = receipt(1)
        for kwargs in [dict(prior=()),dict(prior=(e,r._replace(arrived=30))),
                       dict(prior=receipt(0)),dict(prior=(e,e._replace(code=404))),
                       dict(tick=21+LIMIT),dict(complete=False),dict(verified=False)]:
            s = self.make()
            step(s,1,(start(1),))
            self.assertFalse(step(s,2,**kwargs).supported)

    def test_duplicate_request_and_foreign_lane_stop_observer(self):
        for f in [field(0),Intake(field(1).query._replace(before='b'),0)]:
            s = self.make()
            self.assertFalse(s.issue(f,20,16,(start(1),),(),
                                     verified=True,complete=True).started)
            self.assertFalse(step(s,1,(start(1),)).started)
            self.assertEqual(step(s,2).phases,16)
