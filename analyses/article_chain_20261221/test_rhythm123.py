import unittest
from measure123 import Rhythm,NAMES
from phase_rhythm import Slot,Run,STEP,DELAY,decide

MS=1_000_000


def frame(tick,values=(),b=()):
    def part(xs):
        return None if xs is None else dict(count=len(xs),tail=[[t*MS,200] for t in xs[-4:]])
    return dict(until=tick*STEP-DELAY,parts=[part(values),part(b)])


def runs(times):
    r=Run()
    for t in times:
        r=r.append(t*MS)
    return r


class Cadence(unittest.TestCase):
    def test_reset(self):
        self.assertEqual(runs([0,24,49,60]).pairs,2)
        self.assertEqual(runs([0,25,50,60]).pairs,1)
        self.assertEqual(runs([0,5,205,225]).pairs,2)
        self.assertEqual(runs([0,5,206,225]).pairs,1)
        self.assertEqual(runs([0,5,45,46,47,105,106]).pairs,1)
        self.assertEqual(runs([0,5,45,105,106]).pairs,1)

    def test_no_inflation(self):
        old=Slot().update(frame(4,[12,15,84,90])['parts'][0],190*MS)
        repeated=old.update(frame(5,[12,15,84,90])['parts'][0],240*MS)
        self.assertEqual(old.run,repeated.run)
        self.assertIsNone(old.update(frame(5,[12,15,85,90])['parts'][0],240*MS))
        self.assertIsNone(old.update(frame(5,[12,15,84,90,120])['parts'][0],240*MS))

    def test_gap(self):
        old=Slot().update(frame(4,[0,3,80,85])['parts'][0],190*MS)
        self.assertEqual(old.update(None,240*MS),old)
        newer=[0,3,80,85,210,215,247,250]
        self.assertEqual(old.update(frame(6,newer)['parts'][0],290*MS).run.pairs,4)
        newer.insert(4,191)
        self.assertEqual(old.update(frame(6,newer)['parts'][0],290*MS).run.pairs,2)

    def test_repeated_only(self):
        slots=Slot(run=Run(5,2,16)),Slot()
        for i in range(7):
            for j in range(7):
                if i!=j or i not in (1,4):
                    self.assertEqual(decide(slots,100*MS,i,j),dict.fromkeys(NAMES,i))

    def test_pause_limits(self):
        a,b=Slot(run=Run(0,2,16)),Slot()
        for ns in [STEP-1,STEP,STEP+1,200*MS,200*MS+1]:
            result=decide((a,b),ns,4,4)
            self.assertEqual(result['history']==6,STEP<=ns<=200*MS)
            self.assertEqual(result['quiet']==6,STEP<ns)
            self.assertEqual(result['count']==6,ns<=200*MS)

    def test_leader_and_tie(self):
        a,b=Slot(run=Run(0,2,16)),Slot(run=Run(90*MS,2,15))
        self.assertEqual(decide((a,b),100*MS,1,1)['history'],6)
        self.assertEqual(decide((b,a),100*MS,1,1)['history'],6)
        self.assertEqual(decide((a,a),100*MS,1,1)['history'],1)
        self.assertEqual(decide((a,b),210*MS,1,1)['history'],1)
        self.assertEqual(decide((a,b),210*MS,1,1)['eight'],6)

    def test_parallel(self):
        engine=Rhythm()
        a,b=('c','1'),('c','2')
        values=[x for j in range(16) for x in (100*j+5,100*j+9)]
        for t in range(4,33):
            prefix=[v for v in values if v<50*t-10]
            engine.update(a,t,frame(t,prefix),1,False)
            engine.update(b,t,frame(t,prefix),0,False)
        self.assertEqual(engine.update(b,33,frame(33,values),1,True),1)
        self.assertEqual(engine.update(a,33,frame(33,values),1,True),6)
        self.assertFalse(engine.state)

    def test_missing(self):
        engine=Rhythm()
        a=('c','1')
        engine.update(a,4,frame(4),4,False)
        self.assertEqual(set(engine.step(a,5,frame(5,None),4,False).values()),{4})
        self.assertEqual(engine.step(a,6,frame(6),4,False)['quiet'],6)
        self.assertEqual(engine.step(a,7,frame(7),4,True)['quiet'],6)

    def test_corruption(self):
        engine=Rhythm()
        a=('c','1')
        engine.update(a,4,frame(4,[90]),4,False)
        engine.update(a,5,frame(5,[89]),4,False)
        self.assertEqual(set(engine.step(a,6,frame(6,[90]),4,True).values()),{4})
        self.assertFalse(engine.state)
