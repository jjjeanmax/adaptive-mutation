"""Synthetic-only tests of task isolation, channel order, expiry and monitor equivalence."""
from copy import deepcopy
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from live117 import Combined, MODES, RULES, receiver, parse, pack, EXTRA
from phase_service_pair import support, ServicePair, PairMonitor, MS, STEP
from phase_monitor import ALL
from test_corroboration106 import convert, stream_row, TICKS
from test_live98 import row

END=200*MS
IDS=('s','x')


def example(q,delta=2):
    verb='POST' if q==4 else 'GET'
    events=[((100-delta)*MS,verb,200,7),(99*MS,'flow',None,None),(100*MS,verb,200,9)]
    clients=([(91*MS,1,200)] if q==4 else [])+[(101*MS,1,200)]
    return events,clients


def apply(obj,t=4,base=(),*,q=4,other=6,up=True,available=True,last=False,ids=IDS):
    rows,clients=example(q)
    batch=[dict(occurred_ns=k,source='http',method=m,status=z,local_ref=[x,0]) if m!='flow'
           else dict(occurred_ns=k,source='flow') for k,m,z,x in rows] if t==4 else []
    c=[[v,v,j,z] for v,j,z in clients] if t==4 and up else []
    return obj.apply(ids,t,q,other,base,batch,c,observed=available,available=available,
                     up=up,final=last)


class PairTests(unittest.TestCase):
    def test_support(self):
        for q in (4,5):
            h,c=example(q,3)
            for x in (h,h[::-1]):
                self.assertEqual(support(x,c,END,'pair'),q)
                self.assertEqual(support(x,c,250*MS,'pair'),q)
                self.assertIsNone(support(x,c,250*MS+1,'pair'))
                self.assertEqual(support(x,c,300*MS,'slow'),q)
                self.assertIsNone(support(x,c,END,'only'+str(9-q)))
            self.assertIsNone(support(*example(q,4),END,'pair'))

    def test_multiple_candidates(self):
        h,c=example(4)
        self.assertIsNone(support(h+h[:1],c,END,'pair'))
        self.assertIsNone(support(h,c+c[-1:],END,'pair'))
        self.assertIsNone(support(h+h[1:2],c,END,'pair'))

    def test_flow_and_identity(self):
        h,c=example(5)
        self.assertIsNone(support(h[::2],c,END,'pair'))
        self.assertEqual(support(h[::2],c,END,'no_flow'),5)
        self.assertIsNone(support([*h[:-1],(100*MS,'GET',200,7)],c,END,'pair'))

    def test_distinct_lanes(self):
        h,c=example(4)
        other=[(91*MS,2,200),c[-1]]
        self.assertIsNone(support(h,other,END,'pair'))
        self.assertEqual(support(h,other,END,'no_history'),4)
        self.assertEqual(support(h,[],END,'no_client'),4)
        self.assertIsNone(support(h,[],END,'pair'))

    def test_conflict(self):
        h,c=example(4)
        h2,c2=example(5)
        self.assertIsNone(support(h+[(u+30*MS,m,z,x) for u,m,z,x in h2],
                                  c+[(u+30*MS,2,z) for u,_,z in c2],END,'pair'))

    def test_retirement(self):
        obj=ServicePair()
        self.assertEqual(apply(obj),[(4,4,'observed')])
        self.assertEqual(apply(obj,5,[(4,5,'observed'),(5,0,'observed')]),[(5,0,'observed')])
        self.assertFalse(apply(obj,6,last=True))
        self.assertFalse(obj.entries)

    def test_gap(self):
        obj=ServicePair()
        apply(obj)
        self.assertEqual(apply(obj,5,[(4,6,'missing_source'),(5,6,'missing_source')],available=False),
                         [(5,6,'missing_source')])
        self.assertFalse(obj.entries)

    def test_interleaving_and_late(self):
        obj=ServicePair()
        self.assertFalse(apply(obj,other=3))
        self.assertFalse(apply(obj,ids=('s','y'),up=False))
        self.assertEqual(apply(obj,5),[(5,4,'observed')])
        self.assertFalse(apply(obj,5,ids=('s','y')))
        self.assertFalse(apply(obj,6,[(5,4,'observed')]))
        with self.assertRaises(ValueError):
            apply(obj,6)

    def test_no_lost_primary(self):
        obj=ServicePair()
        self.assertEqual(apply(obj,base=[(4,3,'observed')]),[(4,3,'observed')])
        self.assertFalse(apply(obj,5,up=False))
        self.assertFalse(obj.entries[IDS][1])

    def test_wire(self):
        combined=Combined()
        individual={m:PairMonitor(m) for m in MODES}
        targets={m:receiver(m) for m in RULES}
        for tick in TICKS:
            for job in 'ab':
                r=stream_row(tick,job,blind=job=='b' and tick==9)
                batch=[[tick*STEP-1,tick*STEP-1,0,200]] if job=='a' else []
                extra={k:batch for k in ('regular',*EXTRA)}
                msg=parse(pack(combined.update(dict(r,returns=extra))))
                packet=dict(convert(r),returns=batch,returns_available=True)
                for m,engine in individual.items():
                    expected=engine.update(deepcopy(packet))
                    self.assertEqual(expected['responses'],msg['responses'][m])
                for m,target in targets.items():
                    view=target.receive(dict(expected,mode=m,responses=msg['responses'][m]),tick*STEP+20)
                    if r['final']:
                        self.assertEqual(view.possible,ALL)
        self.assertFalse(any(obj.entries for obj in combined.history.values()))

    def test_direct_evidence(self):
        engine=PairMonitor()
        h,c=example(5)
        events=[dict(source='http',occurred_ns=t,received_ns=t,method=m,status=z,bytes=100,
                     local_ref=[ref,0]) if m!='flow' else
                dict(source='flow',occurred_ns=t,received_ns=t,bytes=100) for t,m,z,ref in h]
        v=dict(convert(row(4)),events=events,returns_available=True,returns=[[k,k,j,z] for k,j,z in c])
        a=SimpleNamespace(possible=(5,),probabilities=[0,0,0,0,0,1])
        with patch('phase_monitor.classify',return_value=a),patch.object(engine.onset,'score',return_value=[ALL]):
            self.assertEqual(engine.update(v)['responses'],[[4,5,'observed']])


if __name__=='__main__':
    unittest.main()
