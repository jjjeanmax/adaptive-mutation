from unittest import TestCase
from collections import Counter,defaultdict
from hashlib import sha256
import oldscore122 as p
from oldscore122 import o, STEP, DUE, TICKS


class TestClock(TestCase):
    def setUp(self):
        self.messages=[[dict(session='a',task='b',tick=i),{}] for i in TICKS]
        self.rows=[[0]*len(o.RULES) for i in TICKS]
        self.cost=[10 for i in TICKS]
        h=sha256()
        for i,m,c in zip(TICKS,self.messages,self.rows,strict=True):
            h.update(o.pack(m))
            h.update(o.pack(['a','b',i,*c]))
        self.seal=h.hexdigest()

    def checked(self):
        return p.reconstruct([self.seal,o.encode(self.rows),o.encode(self.cost)],self.messages)[0]

    def test_queue(self):
        self.cost[0]=STEP+500
        a=self.checked()
        self.assertEqual(a[1][1],5*STEP+510)
        self.assertEqual(a[2][1],6*STEP+10)

    def test_truncation(self):
        self.cost.pop()
        with self.assertRaisesRegex(ValueError,'length'):
            self.checked()

    def test_corruption(self):
        self.rows[19][0]=4
        with self.assertRaisesRegex(ValueError,'seal'):
            self.checked()

    def test_phase_at_exact_request(self):
        g=p.counts()
        t=defaultdict(Counter)
        seq=[(v,a,0 if i==0 else 1) for i,(v,a,_) in enumerate(self.checked())]
        total=p.account(([0,4*STEP],[0,1]),seq,g,t)
        self.assertEqual(g['request'][0][0]['late'],1)
        self.assertEqual(g['receipt'][0][1]['wrong'],1)
        self.assertEqual(total['wrong'],1)
        self.assertEqual(total['correct'],355)
        self.assertEqual(t['all']['timely'],1)

    def test_cut_on_transition_not_a_fresh_hit(self):
        g=p.counts()
        t=defaultdict(Counter)
        seq=[(v,a,1 if i==0 else 6) for i,(v,a,_) in enumerate(self.checked())]
        p.account(([0,4*STEP],[0,1]),seq,g,t)
        self.assertEqual(t['all']['timely'],0)

    def test_exact_expiry(self):
        g=p.counts()
        t=defaultdict(Counter)
        self.cost[0]=DUE
        seq=[(v,a,0) for v,a,_ in self.checked()]
        total=p.account(([0],[0]),seq,g,t)
        # Exactly 250 ms is on time. The last request is at the 18 s horizon.
        self.assertEqual(g['request'][0][0]['late'],1)
        self.assertEqual(g['request'][0][0]['correct'],89)
        self.assertEqual(total['absent'],5)

    def test_empty_class_fails(self):
        self.assertEqual(p.describe(p.counts())['all_passed'],[])

    def test_threshold(self):
        g=p.counts()
        for label in p.CLOCKS:
            for lane in g[label]:
                lane[3].update(correct=16,wrong=1,uncertain=3)
        self.assertEqual(p.describe(g)['all_passed'],[3])
        g['receipt'][1][3]['wrong']+=1
        self.assertEqual(p.describe(g)['all_passed'],[])

    def test_wrong_only_if_definite(self):
        self.assertEqual(p.outcome(6,0,False),'uncertain')
        self.assertEqual(p.outcome(2,0,False),'wrong')
        self.assertEqual(p.outcome(0,0,False),'late')
