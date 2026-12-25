import unittest
from time import perf_counter_ns as clock
from phase_request_switch import Switches, take, updated
from phase_request_ready import PreparedObserver, Query
from phase_request_observer import Completion

try:
    import _phase_receive
except ModuleNotFoundError as e:
    if e.name!='_phase_receive':
        raise
    _phase_receive = None


def owner():
    table = [{(0,):(0,0,0,15,0,0)}]+[{} for _ in range(5)]
    return PreparedObserver((table,540000),{})


def submit(s,tick,i,service,sid='s',dest=None):
    o = s.owner
    q = Query(str(i),sid,i,'GET')
    start = clock()
    mask = s.read(o.version,tick,q,Query(*q),start,True,o,Query(*q),start,True,
                  service,service)
    return mask,(Completion(q,dest or sid,200),None)


def step(s,tick,service,sid='s',dest=None):
    mask,item = submit(s,tick,tick,service,sid,dest)
    if not s.finish(tick,(item,),complete=True):
        raise AssertionError('commit')
    return mask


class SwitchTests(unittest.TestCase):
    receive = staticmethod(take)

    def test_equal_service_and_rotation(self):
        s = Switches(owner(),self.receive)
        self.assertEqual(step(s,0,10),63)
        self.assertEqual(step(s,1,10,'s','z'),8)
        self.assertEqual([step(s,i,11,'z') for i in range(2,7)],[11,11,11,11,8])
        self.assertEqual(step(s,7,10,'z'),11)
        self.assertEqual(step(s,8,11,'other'),63)

    def test_history_does_not_move_in_tick(self):
        s = Switches(owner(),self.receive)
        step(s,0,10)
        a,b = submit(s,1,1,11),submit(s,1,2,10)
        self.assertEqual([a[0],b[0]],[11,8])
        self.assertTrue(s.finish(1,(a[1],b[1]),complete=True))
        self.assertEqual(step(s,3,11),11)

    def test_missing_service_mismatch_and_stale_version(self):
        for u,w in ((0,1),(True,1),(-1,-1),(None,None),(0,0)):
            o = owner()
            s = Switches(o,self.receive)
            old = o.version
            step(s,0,10)
            q = Query('1','s',0,'GET')
            start = clock()
            v = old if (u,w)==(0,0) else o.version
            self.assertEqual(s.read(v,1,q,q,start,True,o,q,start,True,u,w),63)
            self.assertFalse(s.valid)
            self.assertEqual(o.pending,{})

    def test_commit_and_reuse(self):
        o = owner()
        s = Switches(o,self.receive)
        step(s,0,1)
        with self.assertRaises(ValueError):
            Switches(o)
        self.assertEqual(submit(s,1,0,1)[0],63)
        self.assertFalse(s.finish(1,(),complete=True))

    def test_non_read_ends_run(self):
        self.assertEqual(updated((0,3),1,'POST'),(1,4))
        self.assertEqual(updated((1,1),1,'POST'),(1,4))


@unittest.skipUnless(_phase_receive,'compile optional local extension separately')
class NativeSwitchTests(SwitchTests):
    receive = staticmethod(getattr(_phase_receive,'receive',None))

    def test_types_and_untrusted_arguments(self):
        class Spoof:
            def __eq__(self,other):
                raise AssertionError('must check types before equality')
        for field,value in (('request','\u2003'),('request','x'*129),('before',''),
                            ('resource',False),('resource',-1),('resource',-10**80),
                            ('before',Spoof()),('method',Spoof()),('method','GET\0')):
            for slot in (3,4,8):
                o = owner()
                step(Switches(o,self.receive),0,1)
                q = Query('a','s',0,'GET')
                start = clock()
                args = [o,o.version,1,q,q,start,True,o,q,start,True]
                args[slot] = q._replace(**{field:value})
                self.assertEqual(self.receive(*args),63)
                self.assertEqual(bool(o.pending),slot==8)

    def test_expires_even_if_current(self):
        for param,v in ((0,None),(1,None),(2,0),(2,True),(5,False),(6,1),
                        (7,None),(8,None),(9,None),(10,1),(9,2**80)):
            o = owner()
            step(Switches(o,self.receive),0,1)
            q = Query('1','s',1,'GET')
            start = clock()
            args = [o,o.version,1,q,q,start,True,o,q,start,True]
            args[param] = v
            self.assertEqual(self.receive(*args),63)
        o = owner()
        step(Switches(o,self.receive),0,1)
        q = Query('1','s',1,'GET')
        old = clock()-250000000
        self.assertEqual(self.receive(o,o.version,1,q,q,old,True,o,q,old,True),63)
        start = clock()
        self.assertEqual(self.receive(o,o.version,1,q,q,start,True,o,q,start,True),63)
