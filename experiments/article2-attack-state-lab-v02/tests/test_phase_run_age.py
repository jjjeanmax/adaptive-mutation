import unittest

from phase_run_age import STEP,MS,AgeMonitor,Series

LIMITS=(11*STEP,37*STEP,36*STEP,36*STEP,38*STEP,34*STEP)


def frame(tick,swap=False):
    end=tick*STEP-10*MS
    # One isolated early completion, a second channel with a recent triple.
    parts=[dict(count=1,tail=[[5*MS,200]]),
           dict(count=3,tail=[[142*MS,200],[148*MS,200],[150*MS,200]])]
    return dict(until=end,parts=parts[::-1] if swap else parts)


def take(reader,tick,code,f=None,up=True,recent=True):
    return reader.step(tick,f,code,available=up,recent=recent)


class Duration(unittest.TestCase):
    def test_expiry_and_no_self_renewal(self):
        for q in range(7):
            reader=AgeMonitor(LIMITS)
            for i in range(70):
                r=take(reader,i+4,q)
                for k,percent in enumerate((100,None,100,75,125)):
                    expired=q in (1,3,4) and percent and 100*i*STEP>=percent*LIMITS[q]
                    self.assertEqual(r[k],6 if expired else q)

    def test_interruption(self):
        s=Series()
        for i,k in enumerate([1,6,6,6,6,1,6,6,6,6,6,1,4,4]):
            result=s.advance(i+4,k)
            if i==5:
                self.assertEqual(result,5*STEP)
            if i in (11,12):
                self.assertEqual(result,0)
        self.assertEqual(result,STEP)
        with self.assertRaises(ValueError):
            s.advance(17,4)

    def test_reversal_and_limits(self):
        for flip in (False,True):
            reader=AgeMonitor(LIMITS)
            self.assertEqual(take(reader,4,0,frame(4,flip)),(0,)*5)
            for i in range(5,7):
                self.assertEqual(take(reader,i,6,frame(i,flip)),(6,0,0,0,0))
            self.assertEqual(take(reader,7,6,frame(7,flip)),(6,)*5)
        for previous in range(1,7):
            reader=AgeMonitor(LIMITS)
            take(reader,4,previous,frame(4))
            self.assertEqual(take(reader,5,6,frame(5)),(6,)*5)

    def test_missing_and_integrity(self):
        for i in (0,1,2,3):
            reader=AgeMonitor(LIMITS)
            take(reader,4,0,frame(4))
            next_frame=frame(5)
            if i<2:
                next_frame['parts'][i]=None
            self.assertEqual(take(reader,5,6,next_frame,i!=2,i!=3),(6,)*5)
        reader=AgeMonitor(LIMITS)
        take(reader,4,1,frame(4))
        invalid=frame(5)
        invalid['parts'][0]['tail'][0][1]=404
        self.assertEqual(take(reader,5,1,invalid),(6,)*5)
        self.assertEqual(take(reader,6,1,frame(6)),(6,)*5)
        self.assertFalse(reader.valid)

    def test_domain_and_availability(self):
        for bad in [(0,)*6, (True,)*6, LIMITS[:-1], list(LIMITS)]:
            with self.assertRaises(ValueError):
                AgeMonitor(bad)
        for bad in [True,'1',-1,7]:
            with self.assertRaises(ValueError):
                take(AgeMonitor(LIMITS),4,bad)
        reader=AgeMonitor(LIMITS)
        self.assertEqual(take(reader,4,0,frame(4),False),(6,)*5)
        self.assertEqual(take(reader,5,6,frame(5)),(6,)*5)
