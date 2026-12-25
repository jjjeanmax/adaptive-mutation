import unittest
from time import perf_counter_ns
from phase_request_duration import Interval, extend, widen, Answers, Durations, LIMIT
from phase_request_history import Query, Completion


def new():
    return Durations(([{} for _ in range(6)],530000),{},(1,)*5)


def submit(model,tick,r='r',sid='s',method='GET',**changes):
    q = Query(r,sid,0,method)
    start = perf_counter_ns()
    params = dict(version=model.version,tick=tick,q=q,current=Query(*q),start=start,live=True,
                  recipient=model.base.base.owner,active=Query(*q),opened=start,still_live=True,
                  service=2,actual_service=2)
    params.update(changes)
    return model.read(**params),q


def finish(model,k,q,after):
    return model.finish(k,((Completion(q,after,200),None),),complete=True)


class TimeTests(unittest.TestCase):
    def test_widen_only(self):
        for mask in range(1,64):
            self.assertEqual(widen(mask,2,(3,)*5),mask)
            after = widen(mask,3,(3,)*5)
            self.assertEqual(mask&after,mask)
            self.assertEqual(after!=mask,mask in (2,4,8,16,32))
        self.assertEqual([widen(1<<q,7,(5,)*5) for q in range(6)],[1,7,13,25,49,33])

    def test_times(self):
        first = extend(None,'GET',5)
        self.assertEqual(extend(first,'GET',5+LIMIT),Interval('GET',5,5+LIMIT,2))
        self.assertEqual(extend(first,'GET',6+LIMIT),Interval('GET',6+LIMIT,6+LIMIT,1))
        self.assertEqual(extend(first,'POST',6),Interval('POST',6,6,1))

    def test_lineage(self):
        model = new()
        for i in range(3):
            _,q = submit(model,i,str(i),str(i))
            self.assertTrue(finish(model,i,q,str(i+1)))
        self.assertEqual(model.last,{'3':Interval('GET',0,2,3)})
        self.assertEqual(submit(model,4,'next','1')[0],Answers())
        self.assertIsNone(model.version)

    def test_same_tick(self):
        model = new()
        _,a = submit(model,2)
        _,b = submit(model,2,'other','other')
        self.assertEqual(model.last,{})
        self.assertTrue(model.finish(2,tuple((Completion(q,q.before,200),None)
                                             for q in (a,b)),complete=True))
        self.assertEqual(len(model.last),2)

    def test_two_rotations_in_one_tick(self):
        model = new()
        _,a = submit(model,2)
        _,b = submit(model,2,'other','middle')
        group = ((Completion(a,'middle',200),None),(Completion(b,'last',200),None))
        self.assertTrue(model.finish(2,group,complete=True))
        self.assertEqual(model.last,{'last':Interval('GET',2,2,2)})
        self.assertEqual(set(model._bound),{'last'})
        _,c = submit(model,3,'next','last')
        self.assertTrue(finish(model,3,c,'last'))
        self.assertEqual(model.last['last'].count,3)

    def test_retirement_after_same_key_reply(self):
        model = new()
        _,a = submit(model,2)
        _,b = submit(model,2,'other')
        group = ((Completion(a,'s',200),None),(Completion(b,'last',200),None))
        self.assertTrue(model.finish(2,group,complete=True))
        self.assertEqual(model.last,{'last':Interval('GET',2,2,2)})
        self.assertEqual(set(model._bound),{'last'})
        _,c = submit(model,3,'next','last')
        self.assertTrue(finish(model,3,c,'last'))

    def test_changed_history(self):
        for before in (False,True):
            model = new()
            _,q = submit(model,1)
            self.assertTrue(finish(model,1,q,'s'))
            if not before:
                _,q = submit(model,2,'r2')
            model.last['s'] = Interval('GET',0,1,7)
            if before:
                self.assertEqual(submit(model,2,'r2')[0],Answers())
            else:
                self.assertFalse(finish(model,2,q,'s'))
            self.assertIsNone(model.version)

    def test_limits(self):
        for bad in ((1,)*4,(1,1,True,1,1),(0,)*5,[-1]*5):
            with self.assertRaises(ValueError):
                Durations(None,None,bad)

    def test_invalid(self):
        for change in (dict(tick=True),dict(actual_service=5),dict(active=None),
                       dict(version=object()),dict(still_live=False)):
            model = new()
            self.assertEqual(submit(model,change.pop('tick',1),**change)[0],Answers())
            self.assertFalse(model.valid)
