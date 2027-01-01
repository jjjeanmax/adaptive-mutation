import unittest

from phase_resolution463d import resolve, stepper
from phase_consensus463 import Monitor


class HistoryTests(unittest.TestCase):
    def test_conflict(self):
        a=('R',1,(False,True,False))
        b=('R',32,(True,True,False))
        z=('R',63,(False,False,True))
        self.assertEqual(resolve((a,b,z)),(33,32,33,33,32))
        self.assertEqual(resolve((a,b,z)),resolve((z,b,a)))

    def test_mixed_and_unknown(self):
        self.assertEqual(resolve((('H',16,(True,)*3),('R',32,(False,)*3))),(48,)*5)
        self.assertEqual(resolve((('R',63,(True,)*3),)),(63,)*5)
        with self.assertRaises(ValueError):
            resolve(())

    def test_flags_are_before_current(self):
        def vote(h,op):
            return {'O':4,'C':8,'H':16,'R':32}[op]
        m=Monitor(stepper(vote))
        for op,code in [('O',401),('C',200),('H',200),('R',200)]:
            m.feed(None,op,code)
            k=m.feed(0,None,code)
            self.assertEqual(k[0][2],(op=='R',)*3)
            self.assertEqual(resolve(k),(k[0][1],)*5)
        m.finish()

    def test_other_client_cannot_rewrite(self):
        m=Monitor(stepper(lambda h,o:1 if o=='G' else 32))
        m.feed(None,'R',200)
        m.feed(None,'G',200)
        k=m.feed(0,None,200)
        old=resolve(k)
        m.feed(1,None,200)
        self.assertEqual(resolve(k),old)
        self.assertEqual(old,(33,)*5)
        m.finish()


if __name__=='__main__':
    unittest.main()
