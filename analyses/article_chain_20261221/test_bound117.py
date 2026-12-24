"""Synthetic tests for cross-client conflicts, evidence reuse and paired scoring."""
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from test_pair117 import example, convert, row, MS, STEP, ALL
from phase_pair_binding import links,BoundPair,BoundMonitor,BoundReceiver
from score117 import identify,transitions,gate


def input_at(q,shift=0):
    h,c=example(q)
    return [(t+shift,m,z,k,123) for t,m,z,k in h],[(t+shift,i,z) for t,i,z in c]


def batch(h):
    return [dict(source='http',occurred_ns=t,received_ns=t,bytes=n,method=m,status=z,
                 local_ref=[k,0]) if m!='flow' else
            dict(source=m,occurred_ns=t,received_ns=t,bytes=n) for t,m,z,k,n in h]


def apply(obj,tick,q,records=(),clients=(),ids=('s','x'),base=(),up=True):
    return obj.apply(ids,tick,q,6,base,batch(records),[[t,t,i,z] for t,i,z in clients],
                     final=False,available=True,up=up,observed=True)


class StrictTests(unittest.TestCase):
    def test_equal_both(self):
        for q in (4,5):
            h,c=input_at(q)
            self.assertEqual(list(links(h,c,4*STEP))[0][1:],(True,True))
            self.assertEqual(identify([dict(e,occurred_s=e['occurred_ns']/1e9) for e in batch(h)],
                                      [[t,t,i,z] for t,i,z in c],4*STEP,'pair'),q)

    def test_one_size_changed(self):
        for i in range(3):
            h,c=input_at(5)
            h[i]=(*h[i][:-1],124)
            self.assertEqual(list(links(h,c,4*STEP))[0][1:],(False,False))

    def test_other_outer(self):
        h,c=input_at(4)
        other=(100*MS+1,'POST',200,9,123)
        self.assertTrue(all(not v[2] for v in links(h+[other],c,4*STEP)))
        self.assertFalse(apply(BoundPair('unique'),4,4,h+[other],c))

    def test_second_same_service(self):
        h,c=input_at(5)
        self.assertEqual(list(links(h+[(95*MS,'POST',200,9,100)],c,4*STEP))[0][1:],
                         (True,False))

    def test_open_return_edge(self):
        h,c=input_at(4)
        self.assertFalse(list(links(h,c,160*MS))[0][2])
        self.assertTrue(list(links(h,c,160*MS+1))[0][2])

    def test_temporal_collision(self):
        h,c=input_at(4)
        self.assertFalse(list(links(h,c+[(101*MS,9,403)],4*STEP))[0][2])

    def test_entry_block_and_unlock(self):
        obj=BoundPair()
        apply(obj,4,5)
        for t in range(5,13):
            apply(obj,t,6)
        h,c=input_at(5,620*MS-100*MS)
        apply(obj,13,6,h,c)
        self.assertFalse(apply(obj,14,5))
        obj=BoundPair()
        apply(obj,4,5)
        for t in range(5,14):
            apply(obj,t,6)
        h,c=input_at(5,670*MS-100*MS)
        apply(obj,14,6,h,c)
        self.assertEqual(apply(obj,15,5),[(15,5,'observed')])

    def test_older_retired_once(self):
        obj=BoundPair()
        self.assertEqual(apply(obj,4,4,*input_at(4)),[(4,4,'observed')])
        self.assertFalse(apply(obj,5,4,base=[(4,4,'observed')],up=False))
        self.assertFalse(obj.primary.entries['s','x'][-1])
        self.assertFalse(obj.entries)

    def test_no_override_conflict(self):
        h,c=input_at(4)
        h2,c2=input_at(5,30*MS)
        h2[1]=(*h2[1][:-1],999)
        self.assertFalse(apply(BoundPair(),4,4,h+h2,c+[(t,2,z) for t,i,z in c2]))

    def test_monitor_wire(self):
        m,r=BoundMonitor(),BoundReceiver()
        h,c=input_at(5)
        out=SimpleNamespace(possible=(5,),probabilities=[0,0,0,0,0,1])
        v=dict(convert(row(4)),events=batch(h),returns_available=True,returns=[[k,k,i,z] for k,i,z in c])
        with patch('phase_monitor.classify',return_value=out),patch.object(m.onset,'score',return_value=[ALL]):
            msg=m.update(v)
            self.assertEqual(msg['mode'],'bound_entry')
            self.assertEqual(r.receive(msg,4*STEP).possible,(5,))
        self.assertEqual(r.current('s'*12,'a'*12,9*STEP).possible,ALL)

    def test_gate_requires_both_phases(self):
        def result(a,z):
            return dict(phase=[{'hit':h,'wrong':1} for h in (1,1,1,1,a,z)],
                        grid=dict(total=dict(wrong=0),passed=18),failed=[])
        self.assertTrue(gate(result(8,9),result(8,8),0)['passed'])
        self.assertFalse(gate(result(10,7),result(8,8),0)['passed'])
        self.assertFalse(gate(result(8,9),result(8,8),1)['passed'])

    def test_transition_uses_fresh_request(self):
        calls=[((i+4)*STEP,(i+4)*STEP+1,None,0,4) for i in range(477)]
        ref=([0,5*STEP,10*STEP],[3,4,5])
        self.assertEqual(transitions(ref,calls),{(1,4):STEP+1,(2,5):None})


if __name__=='__main__':
    unittest.main()
