import unittest

from phase_recency480c import Ranked, Memory, advance, winners


def lines(*samples):
    return [[(o,200,q) for o in word] for word,q in samples]


class RecencyTest(unittest.TestCase):
    def test_repeat(self):
        state=Ranked.initial()
        for op in 'GOCGGO':
            state=Ranked.step(state,op)
        self.assertEqual(state,(tuple('OGC'),tuple('OGGCOG'),6))
        for _ in range(30):
            state=Ranked.step(state,'O')
        self.assertEqual(state,(tuple('OGC'),('O',)*9,9))

    def test_known(self):
        data=lines(('GOD',0),('GDX',1))
        m=Ranked([data,data])
        h=m.step(m.initial(),'G')
        h=m.step(h,'O')
        self.assertEqual(m.estimate(h,'D',2),(1,1,2,2))
        self.assertEqual(m.estimate(h,'D',32),(1,1,32,32))
        self.assertEqual(m.estimate(h,'X',2)[-2:],(2,2))

    def test_surprise(self):
        a=lines(('GOL',0),('CD',0),('GX',1))
        b=lines(('GOL',1),('CD',1))
        both=Ranked([a,a])
        different=Ranked([a,b])
        h=both.step(both.step(both.initial(),'G'),'O')
        self.assertEqual(both.estimate(h,'D',2)[-2:],(1,3))
        self.assertEqual(different.estimate(h,'D',2)[-2:],(2,2))
        self.assertEqual(both.estimate(h,'R',2),(63,63,2,2))

    def test_tie(self):
        self.assertEqual(winners({0:1,2:2,3:2}),12)
        a=lines(('GOL',0),('GOX',1),('D',0))
        m=Memory(a)
        self.assertEqual(m.fallback(('O','G'),2,'D'),0)
        self.assertEqual(m.fallback((),0,'D'),0)

    def test_invalid(self):
        self.assertRaises(ValueError, advance,(),None)
        self.assertRaises(ValueError, Memory,lines(('C',6)))
        self.assertRaises(ValueError, Ranked,[[]])
        m=Ranked([[],[]])
        for bad in (True,0,64):
            self.assertRaises(ValueError,m.estimate,m.initial(),'C',bad)


if __name__=='__main__':
    unittest.main()
