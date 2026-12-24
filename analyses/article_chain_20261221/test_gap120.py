import random
import unittest

import measure120 as m
from live120 import Combined
from phase_return_gap import ReturnGap, GapMonitor, MS, STEP, evidence, decide
from test_renewal119 import IDS


def history(values=(30,130,230,330)):
    return {9:[(t*MS,200) for t in values],7:[(350*MS,200)]}


def row(tick,seq=(),n=0):
    return dict(rows=[[t*MS,t*MS,k,200] for k,t in seq],until=tick*STEP,count=n)


def packets():
    return [row(4,[(9,30),(9,130)],2),row(5,[(9,230)],3),row(6,n=3),
            row(7,[(9,330)],4),row(8,[(7,350)],5),row(9,n=5),row(10,n=5)]


class Gap(unittest.TestCase):
    def test_strict_ratio(self):
        self.assertEqual(evidence(history(),480*MS),(False,False))
        self.assertEqual(evidence(history(),480*MS,False),(False,True))
        self.assertEqual(evidence(history(),480*MS+1),(False,True))
        self.assertEqual(evidence(history(),580*MS+1),(False,False))
        self.assertEqual(evidence(history(),430*MS),(True,False))

    def test_lane_renaming_and_collision(self):
        h=history()
        self.assertEqual(evidence({100:h[7],93:h[9]},500*MS),(False,True))
        self.assertEqual(evidence({100:h[9]},500*MS),(False,False))
        self.assertEqual(evidence(dict(h,third=h[9]),500*MS),(False,False))
        h[7]=[(330*MS,200)]
        self.assertEqual(evidence(h,500*MS),(False,False))

    def test_no_confirmation(self):
        h=history()
        h[9][0]=(30*MS,401)
        self.assertEqual(evidence(h,500*MS),(False,False))
        self.assertEqual(evidence(history((5,10,30,330)),500*MS),(False,False))
        self.assertEqual(decide('cadence',True,True,3,'observed'),3)
        self.assertEqual(decide('cadence',False,True,6,'empty_window'),6)
        for q in (1,2,4,5):
            self.assertEqual(decide('cadence',False,True,q,'observed'),q)

    def test_lost_last(self):
        for mode,expect in [('cadence',3),('checked',3),('unchecked',0)]:
            obj=ReturnGap(mode)
            stream=packets()
            stream[-1]['count']+=1
            for tick,p in enumerate(stream,4):
                value=obj.apply(IDS,tick,p,3,'observed',tick==10)
            self.assertEqual(value,expect)
            self.assertFalse(obj.entries)

    def test_missing_scope_or_token(self):
        obj=ReturnGap()
        other=(IDS[0],'u'*12)
        for tick,p in enumerate(packets(),4):
            q=obj.apply(IDS,tick,p,6,'observed',False)
            y=obj.apply(other,tick,dict(p,count=None) if tick==5 else p,3,'observed',False)
        self.assertEqual((q,y),(0,3))
        with self.assertRaises(ValueError):
            obj.inspect(IDS,12,row(12),True)

    def test_no_future_or_old_records(self):
        obj=ReturnGap()
        with self.assertRaises(ValueError):
            obj.inspect(IDS,4,row(4,[(9,200)],1),False)
        obj.inspect(IDS,4,row(4),False)
        p=row(5,[(7,220)],1)
        p['rows'][0][1]=100*MS
        self.assertEqual(obj.inspect(IDS,5,p,False),(False,False))
        self.assertFalse(obj.entries[IDS][3])

    def test_joint_engine(self):
        direct=GapMonitor()
        shared=Combined()
        targets={k:m.receiver(k) for k in m.RULES}
        for tick,p in enumerate(packets(),4):
            at=tick*STEP-5*MS
            ev=dict(source='flow',bytes=1000,occurred_ns=at,received_ns=at)
            row=dict(session=IDS[0],task=IDS[1],tick=tick,final=tick==10,sources=m.SOURCES)
            msg=direct.update(dict(row,events=[ev],returns=p))
            client={k:p for k in ('zero','regular','loss','slow')}
            other=shared.update(dict(row,events=[dict(source='flow',bytes=1000,
                                occurred_s=at/1e9,received_s=at/1e9)],returns=client))
            self.assertEqual(msg['responses'],other['responses']['cadence'])
            for k,rx in targets.items():
                rx.receive(dict(msg,mode=k,responses=other['responses'][k]),tick*STEP+2)
        self.assertFalse(direct.gap.entries)

    def test_missing_auxiliary(self):
        direct=GapMonitor()
        row=dict(session=IDS[0],task=IDS[1],tick=4,final=False,sources=m.SOURCES,events=[])
        self.assertEqual(direct.update(row)['responses'][0][1],6)
        self.assertFalse(direct.gap.entries[IDS][3])
        self.assertEqual(direct.update(dict(row,tick=5,final=True))['responses'][0][1],6)

    def test_marker_boundary(self):
        rec=dict(clients=[dict(actor='z',time_s=.15,status=200)])
        seq=list(m.channels(rec,random.Random(1)))
        self.assertEqual([x['regular']['count'] for x in seq[:2]],[0,1])
        self.assertEqual([x['loss']['count'] for x in seq[:2]],[0,1])
        self.assertEqual(seq[0]['zero']['count'],1)


if __name__=='__main__':
    unittest.main()
