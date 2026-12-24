"""Hand-computed task histories, endpoints and independent application clocks."""
from decimal import Decimal
import unittest
from lease116 import STEP, GRID, s, at, bounds, timeline, gate, NAMES
from test_lease116 import packet
from cause116 import reason, overlap


def pair(i,a,z=None,q=None):
    raw=packet(i,rows=a,final=i==7)
    del raw['preview'], raw['returns_available']
    return dict(raw,mode='confirm'),dict(raw,mode='linked',
            responses=[list(r) for r in z] if z is not None else raw['responses']),q


def series():
    return [pair(4,[(4,6,'competing')]),
            pair(5,[],[(5,3,'observed')],3),
            pair(6,[(5,0,'observed')],[]),
            pair(7,[(6,6,'no_followup'),(7,6,'no_followup')])]


class Time(unittest.TestCase):
    def test_overlap_uses_stream_and_phase_interval(self):
        x=[('u',1,5,0,'changed_before_cut'),('u',1,6,0,'changed_after_receipt')]
        y=[x[1],('u',2,9,0,'changed_before_cut'),('v',1,5,4,'changed_in_delivery')]
        both=overlap(x,y)
        self.assertEqual(both['all']['streams']['union'],2)
        self.assertEqual(both['all']['intervals']['union'],3)
        self.assertEqual(both['all']['instants']['union'],4)
        self.assertEqual(both['q0']['instants']['both'],1)
        self.assertEqual(both['before']['intervals']['both'],0)

    def test_change_at_use(self):
        ref=([0,5,12,16],[0,3,4,0])
        self.assertEqual(reason(ref,6,9,10,12,3),'changed_after_receipt')
        self.assertEqual(reason(ref,6,9,12,14,3),'changed_in_delivery')
        self.assertEqual(reason(ref,6,13,14,15,3),'changed_before_cut')
        self.assertEqual(reason(ref,6,13,14,15,4),'correct')
        self.assertEqual(reason(ref,6,13,14,15,2),'different_already')
        with self.assertRaises(ValueError):
            reason(ref,6,13,14,13+STEP,3)

    def test_nonempty_preview_then_normal_delivery(self):
        from test_live98 import row
        from test_linked115 import records
        from test_lease116 import convert, LeaseMonitor, LeaseReceiver, ALL
        from unittest.mock import patch
        from types import SimpleNamespace
        monitor,receiver=LeaseMonitor(),LeaseReceiver('prefer50')
        http,clients=records()
        answer=SimpleNamespace(possible=(3,),probabilities=[0,0,0,1,0,0])
        views=[]
        with patch('phase_monitor.classify',return_value=answer), \
                patch.object(monitor.onset,'score',return_value=[ALL]):
            for i in range(4,8):
                v=convert(row(i,final=i==7,traffic=True))
                v.update(returns_available=True,returns=[])
                if i==4:
                    v.update(events=[dict(source='http',occurred_ns=t,received_ns=t,
                                          method=m,status=z,bytes=123,local_ref=list(ref))
                                     for t,m,z,ref in http],
                             returns=[[t,t,lane,z] for t,lane,z in clients])
                views.append(receiver.receive(monitor.update(v),i*STEP+2))
        self.assertEqual([x.reason for x in views],
                         ['preview','preview_expired','observed','observation_ended'])
        self.assertEqual([x.possible for x in views],[(3,),ALL,(3,),ALL])
        self.assertEqual(views[0].request_ns,views[2].request_ns)

    def test_tail_clipped(self):
        ref=([Decimal('0.01'),s.STOP,s.STOP+10],[0,2,1])
        self.assertEqual(bounds(ref,{}),[Decimal('0.01'),s.STOP])

    def test_missing_and_expiry(self):
        lookup=at([(10,15,2,True,0),(16,28,6,False,0)])
        self.assertEqual(lookup(9,1),('absent',None))
        self.assertEqual(lookup(10,1),('wrong',2))
        self.assertEqual(lookup(Decimal('14.999'),2),('correct',2))
        self.assertEqual(lookup(15,2),('absent',None))
        self.assertEqual(lookup(16,2),('uncertain',None))

    def test_same_packet_clock(self):
        lookup=at([(10,20,1,False,0),(10,22,6,False,0)])
        self.assertEqual(lookup(10,1),('uncertain',None))
        with self.assertRaises(ValueError):
            at([(11,20,1,False,0),(10,22,6,False,0)])

    def test_extra_boundaries(self):
        ref=([0,5],[1,2])
        self.assertEqual(bounds(ref,{'x':[(4,6,1,False,0),(7,None,6,False,0)]}),
                         [0,4,5,6,7,s.STOP])

    def test_grid_size(self):
        self.assertEqual((len(GRID),GRID[0],GRID[-1]),(476,225000000,23975000000))

    def test_common_grid_and_same_request(self):
        data,n=timeline(series(),[i*STEP+2 for i in range(4,8)])
        self.assertEqual(n,1)
        self.assertEqual(set(data),set(NAMES))
        def get(mode,i):
            return at(data[mode])(i,0)
        self.assertEqual(get('confirm',5*STEP+2),('uncertain',None))
        self.assertEqual(get('fill50',5*STEP+2),('wrong',3))
        self.assertEqual(get('fill50',6*STEP),('absent',None))
        self.assertEqual(get('fill100',6*STEP),('wrong',3))
        for mode in ('confirm','fill50','fill100','prefer50','prefer100'):
            self.assertEqual(get(mode,6*STEP+2),('correct',None))
        self.assertEqual(get('linked',6*STEP+2),('wrong',None))
        self.assertEqual(get('cut50',6*STEP+2),('absent',None))

    def test_compare_per_phase(self):
        def row(wrong,correct=10):
            return dict(ns=dict(correct=str(correct),wrong=str(wrong),uncertain='1',absent='1'))
        a=dict(total=row(5),phase=[row(0) for _ in range(6)])
        b=dict(total=row(5),phase=[row(0) for _ in range(6)])
        data=dict(confirm=a,fill50=b,linked=dict(total=row(6)))
        self.assertTrue(gate(data)['passed'])
        b['phase'][4]=row(1)
        self.assertFalse(gate(data)['passed'])
        b['phase'][4]=row(0)
        b['total']=row(5,9)
        self.assertFalse(gate(data)['passed'])


if __name__=='__main__':
    unittest.main()
