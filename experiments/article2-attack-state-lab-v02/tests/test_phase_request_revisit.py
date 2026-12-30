import unittest

from phase_request_arrival import Call, Result, Seen
from phase_request_handler_history import CATALOG, DESCRIBE, READ_REMOTE
from phase_request_outcome_history import Note
from phase_request_revisit import Revisit


class Fixed:
    disabled = False

    def __init__(self,masks):
        self.masks = iter(masks)

    def issue(self,event,*,subtype=None):
        return next(self.masks)

    def finish(self,*args,**kwargs):
        return True


class CheckRevisit(unittest.TestCase):
    def replay(self,*,masks=(32,1,43),prior=True,status=200,back=2,skip=-1,
               notice=None,tick=5):
        m = Revisit(Fixed(masks),require_prior=prior)
        inputs = [(1,READ_REMOTE,2,status),(3,DESCRIBE,0,200),(tick,CATALOG,back,401)]
        r = n = ()
        for j,(at,kind,service,code) in enumerate(inputs):
            q = Call(str(j),'b','GET',service,kind)
            if skip==j:
                r = n = ()
            v = m.issue((at,q,r,notice if j==2 else None,None,n))
            pending = m.pending[3]
            self.assertTrue(m.finish(q.token,ordinary=(Result(q.token,'b',code,j==0),None,10)))
            r = (Seen(q.token,'b',at+1),)
            n = (Note(q.token,'b','b',at+1,at+1,code==200),)
        return v,pending

    def test_does_not_change_subsequent_history(self):
        self.assertEqual(self.replay(),(2,43))

    def test_same_pattern_different_prior(self):
        self.assertEqual(self.replay(masks=(1,1,43)),(43,43))
        self.assertEqual(self.replay(masks=(1,1,43),prior=False),(2,43))
        self.assertEqual(self.replay(masks=(32,3,43)),(43,43))

    def test_missing_late_or_broken(self):
        for args in [dict(status=401),dict(skip=1),dict(skip=2),
                     dict(back=3),dict(notice=(1,2)),dict(tick=4),dict(tick=3)]:
            self.assertEqual(self.replay(**args),(43,43))

    def test_no_invented_answer(self):
        for v in (1,63,8):
            self.assertEqual(self.replay(masks=(32,1,v)),(v,v))
