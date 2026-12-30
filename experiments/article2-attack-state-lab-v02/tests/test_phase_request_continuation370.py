import unittest

from phase_request_continuation370 import Continuation


def step(s, op='O', mask=4, status=200):
    s.begin(op,mask)
    s.finish(status)


class ContinuationTest(unittest.TestCase):
    def setUp(self):
        self.s = Continuation()

    def test_guard(self):
        step(self.s,mask=5,status=401)
        self.assertEqual(self.s.suspend(),(None,None))
        step(self.s)
        self.assertEqual(self.s.suspend(),(8,8))
        self.assertEqual(self.s.suspend(),(None,None))

    def test_no_prior_error(self):
        step(self.s)
        self.assertEqual(self.s.suspend(),(8,None))

    def test_reset_revokes_both_kinds_of_history(self):
        step(self.s,status=401)
        self.s.reset()
        step(self.s)
        self.assertEqual(self.s.suspend(),(8,None))
        step(self.s)
        self.s.reset()
        self.assertEqual(self.s.suspend(),(None,None))

    def test_intermediate_call_or_loss(self):
        for op,code in [('C',401),('O',None),('O',409),('O',0)]:
            step(self.s,status=401)
            step(self.s,op,status=code)
            step(self.s)
            self.assertEqual(self.s.suspend(),(8,None))

    def test_superseded(self):
        step(self.s)
        step(self.s,'H',16)
        self.assertEqual(self.s.suspend(),(None,None))

    def test_not_if_unobserved_or_ambiguous(self):
        for mask in range(1,64):
            step(self.s,mask=mask)
            self.assertEqual(self.s.suspend(),(8,None) if mask==4 else (None,None))
        step(self.s,status=None)
        self.assertEqual(self.s.suspend(),(None,None))

    def test_dependencies_indistinguishable(self):
        for op,mask in [('C',8),('J',16),('G',2)]:
            step(self.s,op,mask)
            self.assertEqual(self.s.suspend(),(None,None))

    def test_distinct_jobs(self):
        spare=Continuation()
        step(self.s,status=401)
        step(spare)
        step(self.s)
        self.assertEqual(spare.suspend(),(8,None))
        self.assertEqual(self.s.suspend(),(8,8))

    def test_order_and_schema(self):
        for op,m in [('Q',4),('O',True),('O',0),('O',64),(1,4)]:
            with self.assertRaises(ValueError):self.s.begin(op,m)
        with self.assertRaises(ValueError):self.s.finish(200)
        self.s.begin('O',4)
        with self.assertRaises(ValueError):self.s.suspend()
        with self.assertRaises(ValueError):self.s.begin('O',4)
        with self.assertRaises(ValueError):self.s.finish(True)
        self.s.finish(200)

if __name__ == '__main__':
    unittest.main()
