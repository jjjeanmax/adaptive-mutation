import unittest

from phase_request_common_window import Call, Result, Seen, OPEN, CATALOG, GAP
from phase_request_independent_windows import IndependentWindows, Window, needed


class TestIndependentWindows(unittest.TestCase):
    def test_intersections(self):
        for low in (-1,0,1,2,3):
            for high in (4,5,6):
                a = Window(low,high)
                for second in range(7):
                    b = Window(second,8)
                    brute = any(low<t<=high and second<t<=8 for t in range(9))
                    self.assertEqual(needed(a,b),1 if brute else 2)
                    self.assertEqual(needed(a,b),needed(b,a))

    def test_missing_and_contradiction(self):
        self.assertEqual(needed(Window(),Window(-1,4)),0)
        known = Window().observed(3,True,True)
        for t in (3,4):
            self.assertEqual(needed(known,known.observed(t,False,True)),0)
        with self.assertRaises(ValueError):
            known.observed(3,True,0)

    def simulate(self,*,repeat=False,verified=True,missing=False,at=70,swap=False,change=False):
        a,b = ('left','right') if not swap else ('right','left')
        m = IndependentWindows()
        step = 0
        receipts = ()
        calls = ([(a,a+'0',True)] if repeat else [])
        first = a+'0' if repeat else a
        calls.extend([(first,first,False),(first,a+'1',True),(b,b,False),(b,b+'1',True)])
        for old,new,ok in calls:
            step += 10
            token = 'op'+str(step)
            m.issue(63,step,Call(token,old,'POST',0,OPEN),receipts)
            m.close(Result(token,new,200 if ok else 401,False),ok,verified or ok)
            receipts = (Seen(token,new,step+1),) if not missing else ()
        v = m.issue(8,at,Call('read',a+'1','GET',0,CATALOG),receipts,changed=change)
        return m,v

    def test_separate_epochs(self):
        m,v = self.simulate()
        self.assertEqual(v,(8,8,9,9,9,9))
        self.assertEqual(m.required,2)
        self.assertEqual(self.simulate(swap=True)[1],v)

    def test_prior_opening(self):
        self.assertEqual(self.simulate(repeat=True)[1],(8,8,9,8,8,8))

    def test_missing_reason(self):
        self.assertEqual(self.simulate(verified=False)[1],(8,8,9,9,8,9))

    def test_dropped_receipts(self):
        self.assertEqual(self.simulate(missing=True)[1],(8,)*6)

    def test_notice(self):
        self.assertEqual(self.simulate(change=True)[1],(8,)*6)

    def test_no_extension_after_gap(self):
        self.assertEqual(self.simulate(at=GAP+20)[1][3],9)
        self.assertEqual(self.simulate(at=GAP+21)[1],(8,)*6)

    def test_renewal_needs_two_prior_completed_reads(self):
        t = GAP+100
        m,initial = self.simulate(at=t)
        self.assertEqual(initial,(8,)*6)
        m.close(Result('read','left1',200,False),None,False)
        second = m.issue(8,t+2,Call('r2','right1','GET',0,CATALOG),(Seen('read','left1',t+1),))
        self.assertEqual(second,(8,)*6)
        m.close(Result('r2','right1',200,False),None,False)
        third = m.issue(8,t+5,Call('r3','right1','GET',0,CATALOG),(Seen('r2','right1',t+4),))
        self.assertEqual(third,(8,8,8,8,8,9))

    def test_conflict_same_tick(self):
        m = IndependentWindows()
        for token in ('one','two'):
            m.issue(63,10,Call(token,'x','POST',0,OPEN))
            m.close(Result(token,'x',401,False),False,True)
        m.issue(63,20,Call('three','y','POST',0,OPEN))
        self.assertTrue(m.unsafe)


if __name__ == '__main__':
    unittest.main()
