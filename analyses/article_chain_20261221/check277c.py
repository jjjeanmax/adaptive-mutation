"""Run with the offline receiver build. No live service or action."""
import unittest
from types import SimpleNamespace
import live277c

Receiver,digest=live277c.receiver()


class ReceiverTests(unittest.TestCase):
    def test_consumed(self):
        r=Receiver(10,clock=iter([10,11,12]).__next__)
        j=r.begin(11,1,1)
        self.assertEqual(r.receive(j,8,7),(10,11,12,8))
        with self.assertRaises(ValueError):
            r.receive(j,8,7)
        self.assertEqual(r.totals[8],1)
        self.assertIsNone(r.active)

    def test_foreign(self):
        r=Receiver(clock=iter([1,2,3]).__next__)
        j=r.begin(1,1,0)
        with self.assertRaises(ValueError):
            r.receive(Receiver().begin(1,1,0),2,0)
        self.assertEqual(r.receive(j,2,0)[-1],2)

    def test_no_rebinding(self):
        r=Receiver()
        j=r.begin(1,1,0)
        with self.assertRaises(AttributeError):
            j.position=2
        with self.assertRaises(ValueError):
            j.__init__(1,2,3)
        with self.assertRaises(ValueError):
            r.begin(2,2,3)

    def test_bad_positions(self):
        for args in ((1,0,1),(1,2,1),(2,1,1),(1,1,-1),(True,1,1)):
            with self.assertRaises(ValueError):
                Receiver().begin(*args)

    def test_bad_message(self):
        r=Receiver(clock=lambda:10)
        j=r.begin(1,1,1)
        for mask,issued in ((0,1),(64,1),(True,1),(1,11),(8,0),(1,True)):
            with self.assertRaises(ValueError):
                r.receive(j,mask,issued)
        self.assertEqual(sum(r.totals),0)

    def test_tied(self):
        r=Receiver(clock=lambda:10)
        self.assertEqual(r.receive(r.begin(1,1,1),2,10),(10,10,10,2))

    def test_expiry(self):
        r=Receiver(clock=lambda:250000010)
        self.assertEqual(r.receive(r.begin(1,1,10),2,10)[-1],63)
        self.assertEqual(r.totals[63],1)

    def test_observe(self):
        r=Receiver(clock=iter(range(10,30)).__next__)
        model=SimpleNamespace(continuation=lambda *a,**kw:SimpleNamespace(joint=8),broken=False)
        self.assertEqual(r.observe(r.begin(1,1,1),model,(None,)*6,None),(10,11,12,13,8,8,False))
        model.broken=True
        self.assertEqual(r.observe(r.begin(2,2,13),model,(None,)*6,None)[-3:],(63,63,True))
        self.assertEqual(r.observe(r.begin(3,3,17),None,(None,)*6,None)[-3:],(63,63,True))
        self.assertEqual(sum(r.totals),3)

    def test_monotonic(self):
        r=Receiver(clock=iter([12,15,13]).__next__)
        with self.assertRaises(RuntimeError):
            r.receive(r.begin(1,1,0),2,10)
        with self.assertRaises(ValueError):
            r.begin(2,2,40)


if __name__=='__main__':
    unittest.main()
