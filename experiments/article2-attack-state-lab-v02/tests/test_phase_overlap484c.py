import unittest

from phase_notice484 import Lane
from phase_overlap484c import Early,busy


class Demo:
    phase = [{'C':(0,8),'G':(0,2)}]
    direct = [{'C':(0,8),'G':(0,1)}]
    map = {(404,False):1,(409,False):2}


class TestEarly(unittest.TestCase):
    def test_receipt_before_start_and_one_shot(self):
        a = Early(Demo())
        a.completed(409)
        self.assertEqual(a.request('C'),(8,8,8,8))
        a.completed(409)
        self.assertEqual(a.request('C'),(8,8,2,2))
        self.assertEqual(a.request('C'),(8,8,8,8))

    def test_multiple(self):
        for events in ((409,200),(200,409),(404,404,409),(409,None,404)):
            a = Early(Demo())
            a.request('C')
            for k in events:
                a.completed(k)
            self.assertEqual(a.request('C'),(8,)*4)

    def test_invalid(self):
        a = Early(Demo())
        for op in ('CG',0,''):
            with self.assertRaises(ValueError):
                a.request(op)
        for k in ('409',409.,True):
            with self.assertRaises(ValueError):
                a.completed(k)

    def test_exact(self):
        a,b = Early(Demo()),Lane(Demo())
        for k,op in zip([None,409,404,409,200,None,409,409],'CCGCCGCC',strict=True):
            if k:
                b.receive(b.send(k))
                a.completed(k)
            p,d,_,e,s = b.take(op)
            self.assertEqual((p,d,e,s),a.request(op))

    def test_backlog(self):
        self.assertEqual(busy(busy(0,20,5),10,20),5)
        self.assertEqual(busy(0,5,20),0)
        self.assertEqual(busy(8,5,13),0)
        for k in (True,1.,-1):
            with self.assertRaises(ValueError):
                busy(k,1,1)


if __name__=='__main__':
    unittest.main()
