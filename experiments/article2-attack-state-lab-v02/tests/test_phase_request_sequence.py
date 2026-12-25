import unittest
from time import perf_counter_ns
from phase_request_sequence import Observation, Sequence, Result, prepare
from phase_request_observer import Witness, Query, Completion


def new():
    return Sequence(([{} for _ in range(6)],530000),{})


def submit(seq,at,obj=0,verb='POST',sid='s',svc=0,**changes):
    q = Query(str(at),sid,obj,verb)
    start = perf_counter_ns()
    params = dict(version=seq.version,tick=at,q=q,current=Query(*q),start=start,live=True,
                  recipient=seq.base.owner,active=Query(*q),opened=start,still_live=True,
                  service=svc,actual_service=svc)
    params.update(changes)
    return seq.read(**params),q


def step(seq,tick,obj,verb,src,ok,*,seen=True,sid='s',to='s',svc=0,wrong=False):
    a,q = submit(seq,tick,obj,verb,sid,svc)
    w = Witness(q,'foreign' if wrong else to,tick,src,ok) if src else None
    status = 401 if seen and not ok else 200
    if not seq.finish(tick,((Completion(q,to,status,seen),w),),complete=True):
        raise AssertionError('history lost')
    return a


def anchor(seq,*,wrong=False):
    for i in range(4):
        step(seq,i,0,'POST','auth',i==3,wrong=wrong and i==3)


def paired(seq,*,wrong=False):
    anchor(seq)
    for i in range(4,6):
        step(seq,i,i,'GET',None,True)
    for i in range(6,10):
        step(seq,i,i%2,'POST','flow' if i%2 else None,True,wrong=wrong and i==7)


class Tests(unittest.TestCase):
    def test_requires_context(self):
        for wrong in (True,False):
            seq = new()
            anchor(seq,wrong=wrong)
            a,q = submit(seq,4,5,'GET')
            self.assertEqual(a,Result() if wrong else Result(63,9,8,True))

    def test_flow(self):
        seq = new()
        paired(seq)
        self.assertEqual(submit(seq,10,8,'GET')[0],Result(63,33,32,True))

    def test_interrupted_reads(self):
        seq = new()
        paired(seq)
        step(seq,10,9,'GET','flow',True)
        step(seq,11,7,'POST','flow',True)
        self.assertEqual(submit(seq,12,8,'GET')[0],Result())

    def test_requires_same_pair(self):
        for obj,target in ((0,16),(1,63),(99,63)):
            seq = new()
            paired(seq)
            self.assertEqual(submit(seq,10,obj)[0].conditional,target)

    def test_bound(self):
        for verb,svc,sid in (('GET',1,'s'),('POST',0,'other')):
            seq = new()
            paired(seq)
            self.assertEqual(submit(seq,10,0,verb,sid,svc)[0],Result())

    def test_no_flow_witness(self):
        seq = new()
        paired(seq,wrong=True)
        self.assertEqual(submit(seq,10,8,'GET')[0],Result())

    def test_missing_or_changed_history(self):
        for slot in ('rows','prepared','service','other'):
            seq = new()
            anchor(seq)
            if slot=='service':
                seq.base.history['s'] = (1,4)
            elif slot=='other':
                seq.rows['s'] = seq.rows['s'][:-1]
            else:
                getattr(seq,slot).clear()
            self.assertEqual(submit(seq,4,5,'GET')[0],Result())
            self.assertFalse(seq.valid)

    def test_loss_of_binding(self):
        for change in (dict(still_live=False),dict(actual_service=1),dict(recipient=new()),
                       dict(active=Query('x','s',0,'GET')),dict(version=object()),
                       dict(start=0,opened=0),dict(service=False),dict(tick=True)):
            seq = new()
            anchor(seq)
            self.assertEqual(submit(seq,4,5,'GET',**change)[0],Result())
            self.assertFalse(seq.valid)

    def test_key_rotation_and_gap(self):
        seq = new()
        anchor(seq)
        step(seq,4,2,'GET',None,True,seen=False,to='new')
        self.assertNotIn('s',seq.prepared)
        self.assertEqual(submit(seq,5,3,'GET',sid='new')[0].conditional,8)

    def test_contradiction_or_error(self):
        for source in (None,'flow'):
            seq = new()
            paired(seq)
            step(seq,10,2,'GET',source,False)
            self.assertEqual(submit(seq,11,3,'GET')[0],Result())

    def test_same_tick_no_leakage(self):
        seq = new()
        for i in range(3):
            step(seq,i,0,'POST','auth',False)
        a,q = submit(seq,3)
        nxt = Query('second','s',3,'GET')
        r,_ = submit(seq,3,q=nxt,current=nxt,active=nxt)
        self.assertEqual((a,r),(Result(),Result()))
        self.assertTrue(seq.finish(3,((Completion(q,'s',200),Witness(q,'s',3,'auth',True)),
                                      (Completion(nxt,'s',200),None)),complete=True))
        self.assertEqual(submit(seq,4,4,'GET')[0].conditional,8)

    def test_not_enough_observations(self):
        x = Observation(0,0,'POST','auth',True,False)
        self.assertEqual(prepare((x,x,x,x)),(None,None))

    def test_reject_incomplete(self):
        seq = new()
        _,q = submit(seq,0)
        self.assertFalse(seq.finish(0,((Completion(q,'s',200),None),),complete=False))
        self.assertEqual(submit(seq,1)[0],Result())

    def test_substituted_hint(self):
        for value in (8,True,'8'):
            seq = new()
            step(seq,0,1,'GET',None,True)
            seq.prepared['s'] = (seq.rows['s'],value,None)
            self.assertEqual(submit(seq,1,1,'GET')[0],Result())
            self.assertFalse(seq.valid)

    def test_substituted_view(self):
        seq = new()
        anchor(seq)
        seq.base.owner._views['s'] = None
        self.assertEqual(submit(seq,4,5,'GET')[0],Result())
        self.assertFalse(seq.valid)

    def test_damage_after_read(self):
        for x in ('row','key','value','pending','counter'):
            seq = new()
            anchor(seq)
            _,q = submit(seq,4,5,'GET')
            if x=='row':
                seq.rows.clear()
            elif x=='pending':
                seq.pending[q.request] = None
            elif x=='counter':
                seq.base.history['s'] = (0,None)
            elif x=='key':
                seq.base.pending['other'] = seq.base.pending.pop(q.request)
            else:
                seq.base.pending[q.request] = 3
            self.assertFalse(seq.finish(4,((Completion(q,'s',200),None),),complete=True))
            self.assertFalse(seq.valid)
