import importlib.util
import unittest
from time import perf_counter_ns as clock
from phase_request_ready import PreparedObserver, Query
from phase_request_observer import Completion
from phase_request_switch import Switches


@unittest.skipUnless(importlib.util.find_spec('_phase_inline'),'optional local extension')
class Inline(unittest.TestCase):
    def setUp(self):
        import _phase_inline
        self.read = _phase_inline.read

    def new(self):
        table = [{(0,):(0,0,0,15,0,0)}]+[{} for _ in range(5)]
        return Switches(PreparedObserver((table,540000),{}))

    def args(self,s,i,k):
        q = Query(str(i),'s',i,'GET')
        a = clock()
        return [s,s.version,i,q,Query(*q),a,True,s.owner,Query(*q),a,True,k,k]

    def run_step(self,s,i,k):
        args = self.args(s,i,k)
        mask = self.read(*args)
        self.assertTrue(s.finish(i,((Completion(args[3],'s',200),None),),complete=True))
        return mask

    def test_in_same_lineage(self):
        s = self.new()
        self.assertEqual([self.run_step(s,i,k) for i,k in enumerate([4,4,5,5,5,5,5])],
                         [63,8,11,11,11,11,8])

    def test_reject_wrong_snapshot_service_or_start(self):
        for slot,value in ((1,None),(3,None),(4,None),(6,False),(7,None),(8,None),
                           (9,0),(10,False),(11,False),(11,-1),(12,2)):
            s = self.new()
            self.run_step(s,0,3)
            args = self.args(s,1,3)
            args[slot] = value
            self.assertEqual(self.read(*args),63)
            self.assertEqual(self.read(*self.args(s,1,3)),63)

    def test_expired_current_and_pending(self):
        s = self.new()
        self.run_step(s,0,5)
        args = self.args(s,1,6)
        args[5] = args[9] = clock()-250000000
        self.assertEqual(self.read(*args),63)
        self.assertEqual(self.read(*self.args(s,1,6)),63)

    def test_post_break_and_large_key(self):
        s = self.new()
        self.run_step(s,0,1)
        args = self.args(s,1,2**80)
        args[3] = args[4] = args[8] = Query('1','s',0,'POST')
        self.assertEqual(self.read(*args),63)
        self.assertTrue(s.finish(1,((Completion(args[3],'s',200),None),),complete=True))
        self.assertEqual(self.run_step(s,2,2**80),8)
