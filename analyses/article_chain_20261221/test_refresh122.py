from unittest import TestCase
import measure122 as m
from phase_refresh import Refresh, STEP, DELAY, NAMES, arrived

SCOPE=('s','x')


def row(tick,ten=6,proposed=1,renew=6,prob=900_000,main_lag=0,client_lag=0,missing=False):
    a=tick*STEP-DELAY
    tail=[[a-STEP-client_lag,200]]
    x=(tick-1)/20
    event={'occurred_s':x-main_lag/1e9,'received_s':x}
    frame=dict(parts=[dict(count=1,tail=tail),None if missing else dict(count=0,tail=[])],until=a)
    return [tick,[event],frame,renew,ten,True,proposed,prob,proposed,ten,False]


class Cases(TestCase):
    def setUp(self):
        self.rule=Refresh()

    def send(self,tick,*args,**kw):
        return self.rule.step(SCOPE,*row(tick,*args,**kw))

    def test_no_self_confirmation(self):
        for j in range(4,17):
            d=self.send(j)
            self.assertEqual(list(d.values()),[1,1,6,6,6])

    def test_boundaries(self):
        self.send(4,1)
        for j in range(5,30):
            d=self.send(j,1 if j in (10,15,20,25) else 6)
            self.assertEqual(d['refresh'],1 if j<=28 else 6)
            self.assertEqual(d['short'],1 if j<=9 or j in (10,15,20,25) else 6)

    def test_expiry(self):
        self.send(4,1)
        for j in range(5,10):
            self.assertEqual(self.send(j)['refresh'],1)
        self.assertEqual(self.send(10)['refresh'],6)

    def test_q3_block(self):
        for marker in ('renew','ten'):
            rule=Refresh()
            rule.step(SCOPE,*row(4,**{marker:3}))
            for j in range(5,11):
                d=rule.step(SCOPE,*row(j,0 if j==5 else 6,0))
                self.assertEqual(d['refresh'],0 if j in (5,10) else 6)
                self.assertEqual(d['recent'],0)

    def test_task(self):
        self.send(4,2)
        self.rule.step(('s','y'),*row(4,1))
        self.assertEqual(self.rule.step(('s','y'),*row(5))['refresh'],1)
        self.assertEqual(self.send(5)['refresh'],6)

    def test_late_event(self):
        self.send(4,1)
        for j,kw in enumerate((dict(main_lag=1),dict(client_lag=1)),5):
            out=self.send(j,**kw)
            self.assertEqual(list(out.values()),[1,6,6,6,6])

    def test_incomplete(self):
        self.send(4,1)
        self.assertEqual(set(self.send(5,missing=True).values()),{6})

    def test_cut_not_visible(self):
        a=row(4)
        a[1][0]['received_s']=.2
        with self.assertRaises((ValueError,AssertionError)):
            arrived(*a[:3])
        a=row(4)
        a[2]['parts'][0]['tail'][0][0]=a[2]['until']
        with self.assertRaises((ValueError,AssertionError)):
            arrived(*a[:3])

    def test_tied(self):
        self.send(4,1)
        self.assertEqual(self.send(5,prob=500_000)['same'],6)
        self.assertEqual(self.send(6,prob=500_001)['same'],1)

    def test_mismatch(self):
        a=row(4)
        a[6]=0
        self.assertEqual(set(self.rule.step(SCOPE,*a).values()),{6})

    def test_gap(self):
        self.send(4,1)
        self.rule.step(SCOPE,5,[],None,6,6,False,6,-1,6,6,False)
        self.assertEqual(self.send(6)['refresh'],6)
        self.send(7,1)
        self.assertEqual(self.rule.state[SCOPE].since,4)

    def test_release(self):
        self.send(4,1)
        a=row(5)
        a[-1]=True
        self.assertEqual(self.rule.step(SCOPE,*a)['refresh'],1)
        self.assertEqual(self.rule.state,{})

    def test_gap_out_of_order(self):
        self.send(4,1)
        with self.assertRaises((ValueError,AssertionError)):
            self.send(6)
        self.assertEqual(self.send(5)['refresh'],1)

    def test_cannot_relabel(self):
        self.send(4,1)
        self.assertEqual(set(self.send(5,2).values()),{2})
        self.assertEqual(self.send(6)['refresh'],6)

    def test_unchanged_veto(self):
        a=row(4,ten=1)
        a[-2]=6
        self.assertEqual(set(self.rule.step(SCOPE,*a).values()),{6})
